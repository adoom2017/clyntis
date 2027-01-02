pub mod adblock;
pub mod auto;
pub mod compat;
pub mod crypto;
pub mod custom;
pub mod mitm;
pub mod network;
pub mod overrides;
pub mod rewrite;
pub mod uri;
pub use auto::AutoRouting;
pub use compat::*;
pub use uri::TailscaleNodeInput;
pub mod rule;
pub mod syntax;

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use std::{
    collections::{HashMap, HashSet},
    net::IpAddr,
};

#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    #[default]
    Rule,
    Global,
    Direct,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct Config {
    pub port: u16,
    pub socks_port: u16,
    pub mixed_port: u16,
    pub allow_lan: bool,
    pub bind_address: String,
    #[serde(skip_serializing)]
    pub authentication: Vec<String>,
    pub mode: Mode,
    pub ipv6: bool,
    pub log_level: String,
    pub log: Log,
    pub proxies: Vec<Proxy>,
    pub proxy_groups: Vec<Group>,
    pub rules: Vec<String>,
    /// Automatic GeoIP/GeoSite routing mode (`whitelist` or `blacklist`) when
    /// a profile defines `proxies:` and omits `rules:`.
    pub auto_routing: AutoRouting,
    pub dns: Dns,
    pub tun: Tun,
    pub external_controller: Option<String>,
    #[serde(skip_serializing)]
    pub secret: String,
    pub rule_providers: std::collections::BTreeMap<String, RuleProvider>,
    pub geodata_mode: bool,
    pub geox_url: GeoUrls,
    pub geo_auto_update: bool,
    pub geo_update_interval: u64,
    pub unified_delay: bool,
    pub tcp_concurrent: bool,
    pub external_ui: String,
    pub find_process_mode: String,
    pub keep_alive_interval: u64,
    pub global_client_fingerprint: String,
    pub hosts: std::collections::BTreeMap<String, Strings>,
    /// Networks by name, and the hosts and DNS policy applied on them.
    pub networks: std::collections::BTreeMap<String, network::Network>,
    pub network_overrides: Vec<network::NetworkOverride>,
    pub profile: Profile,
    pub ntp: Ntp,
    pub sniffer: Sniffer,
    pub adblock: adblock::Adblock,
    /// Clyntis only: HTTPS decryption for inspecting requests.
    pub mitm: mitm::Mitm,
    /// Clyntis only: rewriting decrypted HTTP with Surge, Loon and
    /// Quantumult X modules.
    pub rewrite: rewrite::Rewrite,
    /// Clyntis only: false keeps every `type: tailscale` proxy stopped (no
    /// control, DERP or tailnet names); connections routed to one fail.
    pub tailscale_enable: bool,
    #[serde(skip)]
    pub directory: std::path::PathBuf,
    #[serde(skip)]
    pub internal_allow_native_profile: bool,
    /// Packet-tunnel hosts provide networking rather than a native interface.
    #[serde(skip)]
    pub internal_host_packet_io: bool,
}
impl Default for Config {
    fn default() -> Self {
        Self {
            port: 0,
            socks_port: 0,
            mixed_port: 0,
            allow_lan: false,
            bind_address: "*".into(),
            authentication: vec![],
            mode: Mode::Rule,
            ipv6: true,
            log_level: "info".into(),
            log: Log::default(),
            proxies: vec![],
            proxy_groups: vec![],
            rules: vec!["MATCH,DIRECT".into()],
            auto_routing: AutoRouting::Whitelist,
            dns: Dns::default(),
            tun: Tun::default(),
            external_controller: None,
            secret: String::new(),
            rule_providers: Default::default(),
            geodata_mode: false,
            geox_url: GeoUrls::default(),
            geo_auto_update: false,
            geo_update_interval: 24,
            unified_delay: false,
            tcp_concurrent: false,
            external_ui: String::new(),
            find_process_mode: "strict".into(),
            // Keep mobile CGNAT/router mappings (typically 120-180 s) alive for
            // long-lived background streams without probing as aggressively as desktop.
            keep_alive_interval: if cfg!(target_os = "ios") { 75 } else { 30 },
            global_client_fingerprint: "chrome".into(),
            hosts: Default::default(),
            networks: Default::default(),
            network_overrides: vec![],
            profile: Profile::default(),
            ntp: Ntp::default(),
            sniffer: Sniffer::default(),
            adblock: adblock::Adblock::default(),
            mitm: mitm::Mitm::default(),
            rewrite: rewrite::Rewrite::default(),
            tailscale_enable: true,
            directory: ".".into(),
            internal_allow_native_profile: false,
            internal_host_packet_io: false,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct Log {
    pub log_level: String,
    pub log_path: String,
    pub max_size: u64,
    pub max_age: u64,
    pub max_backups: usize,
    pub compress: bool,
}
impl Default for Log {
    fn default() -> Self {
        Self {
            log_level: "info".into(),
            log_path: String::new(),
            max_size: 10,
            max_age: 3,
            max_backups: 0,
            compress: true,
        }
    }
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct Proxy {
    pub name: String,
    #[serde(rename = "type")]
    pub kind: ProxyKind,
    /// Required except for `tailscale`, which finds peers through its tailnet.
    #[serde(default)]
    pub server: String,
    #[serde(default)]
    pub port: u16,
    #[serde(default, skip_serializing, deserialize_with = "relaxed_uuid")]
    pub uuid: Option<uuid::Uuid>,
    #[serde(default, skip_serializing)]
    pub password: String,
    #[serde(default)]
    pub tls: bool,
    #[serde(default = "yes")]
    pub udp: bool,
    #[serde(default)]
    pub servername: Option<String>,
    #[serde(default)]
    pub sni: Option<String>,
    #[serde(default)]
    pub skip_cert_verify: bool,
    #[serde(default)]
    pub alpn: Vec<String>,
    #[serde(default = "tcp")]
    pub network: String,
    #[serde(default)]
    pub flow: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encryption: Option<String>,
    #[serde(default)]
    pub client_fingerprint: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        alias = "pinSHA256",
        alias = "pin-sha256"
    )]
    pub fingerprint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "caStr")]
    pub ca_str: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "echOpts")]
    pub ech_opts: Option<EchOpts>,
    #[serde(default)]
    pub reality_opts: Option<Reality>,
    #[serde(default)]
    pub packet_encoding: Option<String>,
    #[serde(default)]
    pub xudp: bool,
    #[serde(default)]
    pub obfs: Option<String>,
    #[serde(default, skip_serializing)]
    pub obfs_password: String,
    #[serde(default)]
    pub ports: Option<String>,
    #[serde(default = "hop", deserialize_with = "compat::string_or_number")]
    pub hop_interval: String,
    #[serde(default, deserialize_with = "compat::option_string_or_number")]
    pub up: Option<String>,
    #[serde(default, deserialize_with = "compat::option_string_or_number")]
    pub down: Option<String>,
    #[serde(default)]
    pub ip_version: String,
    #[serde(default)]
    pub tfo: bool,
    #[serde(default)]
    pub ws_opts: WsOptions,
    #[serde(default)]
    pub grpc_opts: GrpcOptions,
    #[serde(default)]
    pub protocol: String,
    #[serde(default, skip_serializing)]
    pub auth_str: String,
    #[serde(default, skip_serializing)]
    pub recv_window_conn: Option<serde_yaml::Value>,
    #[serde(default, skip_serializing)]
    pub recv_window: Option<serde_yaml::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwnd: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "udpMtu")]
    pub udp_mtu: Option<u16>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        alias = "initialStreamReceiveWindow",
        alias = "init-stream-receive-window",
        alias = "initStreamReceiveWindow"
    )]
    pub initial_stream_receive_window: Option<u64>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        alias = "maxStreamReceiveWindow"
    )]
    pub max_stream_receive_window: Option<u64>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        alias = "initialConnectionReceiveWindow",
        alias = "init-conn-receive-window",
        alias = "initConnReceiveWindow"
    )]
    pub initial_connection_receive_window: Option<u64>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        alias = "maxConnectionReceiveWindow",
        alias = "max-conn-receive-window",
        alias = "maxConnReceiveWindow"
    )]
    pub max_connection_receive_window: Option<u64>,
    #[serde(default)]
    pub disable_mtu_discovery: bool,
    #[serde(default, alias = "brutalDisableLossCompensation")]
    pub disable_loss_compensation: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub congestion: Option<String>,
    #[serde(default)]
    pub fast_open: bool,
    /// Another proxy (or group) that carries this proxy's own connections;
    /// for `tailscale`, its control-server and DERP connections.
    #[serde(default)]
    pub dialer_proxy: Option<String>,
    #[serde(flatten)]
    pub tailscale: TailscaleOptions,
}
/// mihomo's `type: tailscale` fields.
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub struct TailscaleOptions {
    #[serde(default, skip_serializing)]
    pub auth_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub control_url: Option<String>,
    /// Relative to the configuration directory; default `tailscale/<name>`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state_dir: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub ephemeral: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accept_routes: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_node: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_node_allow_lan_access: Option<bool>,
    /// Clyntis only: TCP ports on this node's tailnet address forwarded to a
    /// service on this device.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub serve: Option<Vec<ServeRule>>,
}
/// One `serve` entry of a `type: tailscale` proxy.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct ServeRule {
    /// Port opened on this node's tailnet address.
    pub port: u16,
    /// Where accepted connections go: an address of this device only.
    pub to: std::net::SocketAddr,
    /// Peers allowed to connect, by MagicDNS name or tailnet address.
    /// Absent: every peer in the network map.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow: Option<Vec<String>>,
}
/// Local ports of the node's own outbound tailnet connections.
pub const TAILSCALE_EPHEMERAL_PORTS: std::ops::RangeInclusive<u16> = 49152..=65000;
impl Proxy {
    /// Returns the proxy's primary port, deriving the first port from `ports`
    /// for Hysteria 2 when `port` is omitted (`0`).
    pub fn effective_port(&self) -> u16 {
        if self.port != 0 {
            self.port
        } else if self.kind == ProxyKind::Hysteria2 {
            self.ports
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .and_then(|s| parse_ports(s).ok())
                .and_then(|v| v.first().copied())
                .unwrap_or(0)
        } else {
            0
        }
    }
}
impl std::fmt::Debug for Proxy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Proxy")
            .field("name", &self.name)
            .field("kind", &self.kind)
            .finish_non_exhaustive()
    }
}
fn yes() -> bool {
    true
}
/// Xray's VLESS UUID mapping standard treats a custom non-empty string as the
/// name in UUIDv5 with the nil UUID namespace. A textual UUID remains unchanged.
fn relaxed_uuid<'de, D: serde::Deserializer<'de>>(de: D) -> Result<Option<uuid::Uuid>, D::Error> {
    use sha1::{Digest, Sha1};
    let value = Option::<String>::deserialize(de)?;
    value
        .map(|value| {
            if value.is_empty() {
                return Err(serde::de::Error::custom("VLESS uuid must not be empty"));
            }
            if let Ok(id) = uuid::Uuid::parse_str(&value) {
                return Ok(id);
            }
            let mut digest = Sha1::new();
            digest.update([0; 16]);
            digest.update(value.as_bytes());
            let mut bytes: [u8; 16] = digest.finalize()[..16].try_into().unwrap();
            bytes[6] = (bytes[6] & 0x0f) | 0x50;
            bytes[8] = (bytes[8] & 0x3f) | 0x80;
            Ok(uuid::Uuid::from_bytes(bytes))
        })
        .transpose()
}
fn tcp() -> String {
    "tcp".into()
}
fn hop() -> String {
    "30s".into()
}
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ProxyKind {
    Vless,
    #[serde(alias = "hy2")]
    Hysteria2,
    Trojan,
    Tailscale,
}
/// Decodes a Base64 key used in REALITY (`public-key`, `mldsa65-verify`),
/// accepting URL-safe or standard Base64, with or without `=` padding.
pub fn decode_reality_base64(raw: &str) -> Result<Vec<u8>> {
    use base64::{
        Engine,
        engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD},
    };
    let s = raw.trim();
    URL_SAFE_NO_PAD
        .decode(s)
        .or_else(|_| URL_SAFE.decode(s))
        .or_else(|_| STANDARD_NO_PAD.decode(s))
        .or_else(|_| STANDARD.decode(s))
        .context("invalid base64 encoding")
}

/// Validates a VLESS `encryption` string: `"none"` or Xray-core v25.8+
/// `mlkem768x25519plus.<mode>.<rtt>[.<padding>...].<encapsulation-key>...`.
pub fn validate_vless_encryption(raw: &str) -> Result<()> {
    use base64::{
        Engine,
        engine::general_purpose::{URL_SAFE, URL_SAFE_NO_PAD},
    };
    let s = raw.trim();
    ensure!(!s.is_empty(), "VLESS encryption must not be empty");
    if s.eq_ignore_ascii_case("none") {
        return Ok(());
    }
    let parts: Vec<&str> = s.split('.').collect();
    ensure!(
        parts.len() >= 4 && parts[0] == "mlkem768x25519plus",
        "unsupported VLESS encryption: {s}"
    );
    ensure!(
        matches!(parts[1], "native" | "xorpub" | "random"),
        "invalid VLESS encryption mode {:?} (expected native, xorpub, or random)",
        parts[1]
    );
    ensure!(
        matches!(parts[2], "0rtt" | "1rtt"),
        "invalid VLESS encryption RTT {:?} (expected 0rtt or 1rtt)",
        parts[2]
    );
    let mut keys = 0usize;
    for part in &parts[3..] {
        ensure!(!part.is_empty(), "empty segment in VLESS encryption string");
        let decoded_key = URL_SAFE_NO_PAD
            .decode(part)
            .or_else(|_| URL_SAFE.decode(part))
            .ok()
            .filter(|b| b.len() == 32 || b.len() == 1184);
        if decoded_key.is_some() {
            keys += 1;
            continue;
        }
        if keys == 0 && part.contains('-') {
            let nums: Vec<&str> = part.split('-').collect();
            ensure!(
                nums.len() == 3
                    && nums
                        .iter()
                        .all(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit())),
                "invalid VLESS encryption padding spec {part:?}"
            );
            let prob: u32 = nums[0]
                .parse()
                .with_context(|| format!("invalid padding probability in {part:?}"))?;
            let min: u32 = nums[1]
                .parse()
                .with_context(|| format!("invalid padding min in {part:?}"))?;
            let max: u32 = nums[2]
                .parse()
                .with_context(|| format!("invalid padding max in {part:?}"))?;
            ensure!(
                prob <= 100 && min <= max,
                "invalid VLESS encryption padding bounds in {part:?}"
            );
            continue;
        }
        bail!(
            "invalid VLESS encryption segment {part:?} (expected 32-byte X25519 or 1184-byte ML-KEM-768 base64url key)"
        );
    }
    ensure!(
        keys > 0,
        "VLESS mlkem768x25519plus encryption requires at least one encapsulation key"
    );
    Ok(())
}

/// Parses a SHA-256 certificate fingerprint from either 64 hexadecimal digits
/// (with optional `:` separators) or Base64 encoding 32 bytes.
pub fn parse_sha256_fingerprint(raw: &str) -> Result<[u8; 32]> {
    let s = raw.trim();
    ensure!(!s.is_empty(), "SHA-256 fingerprint must not be empty");
    let decode_hex = |hex_str: &str| -> Result<[u8; 32]> {
        ensure!(
            hex_str.len() == 64 && hex_str.bytes().all(|b| b.is_ascii_hexdigit()),
            "invalid hex SHA-256 fingerprint"
        );
        let mut out = [0u8; 32];
        let bytes = hex_str.as_bytes();
        for i in 0..32 {
            let hi = (bytes[i * 2] as char).to_digit(16).unwrap() as u8;
            let lo = (bytes[i * 2 + 1] as char).to_digit(16).unwrap() as u8;
            out[i] = (hi << 4) | lo;
        }
        Ok(out)
    };
    if s.contains(':') {
        ensure!(
            !s.starts_with(':') && !s.ends_with(':') && !s.contains("::"),
            "invalid colon-separated SHA-256 fingerprint"
        );
        let stripped: String = s.chars().filter(|&c| c != ':').collect();
        return decode_hex(&stripped);
    }
    if s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return decode_hex(s);
    }
    if let Ok(decoded) = decode_reality_base64(s)
        && decoded.len() == 32
    {
        let mut out = [0u8; 32];
        out.copy_from_slice(&decoded);
        return Ok(out);
    }
    bail!(
        "invalid SHA-256 fingerprint (expected 64 hex chars with optional ':' separators, or base64 of 32 bytes)"
    )
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct EchOpts {
    #[serde(default)]
    pub enable: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        alias = "queryServerName"
    )]
    pub query_server_name: Option<String>,
}

fn validate_ech_opts(ech: &EchOpts) -> Result<()> {
    if let Some(cfg) = ech.config.as_deref().filter(|s| !s.trim().is_empty()) {
        let decoded = decode_reality_base64(cfg).context("invalid base64 in ech-opts.config")?;
        ensure!(!decoded.is_empty(), "ech-opts.config must not be empty");
    }
    if let Some(qsn) = ech
        .query_server_name
        .as_deref()
        .filter(|s| !s.trim().is_empty())
    {
        ensure!(
            !qsn.bytes()
                .any(|b| b.is_ascii_control() || b.is_ascii_whitespace()),
            "invalid ech-opts.query-server-name"
        );
    }
    Ok(())
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct Reality {
    #[serde(alias = "publicKey")]
    pub public_key: String,
    /// Optional, as in mihomo; empty means an all-zero short ID.
    #[serde(default, alias = "shortId")]
    pub short_id: String,
    /// mihomo's switch for the X25519MLKEM768 key share. Absent keeps the
    /// browser profile's shares (the patched BoringSSL reuses the X25519 secret
    /// so old and new servers authenticate); `false` removes the hybrid share.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub support_x25519mlkem768: Option<bool>,
    /// Xray-core v25.7+ ML-DSA-65 post-quantum server certificate verification key (1952 bytes, base64).
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        alias = "mldsa65Verify",
        alias = "pqv"
    )]
    pub mldsa65_verify: Option<String>,
    /// Initial path for Xray-core's HTTP/2 decoy spider fallback when a non-REALITY cert is returned.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        alias = "spiderX",
        alias = "spx"
    )]
    pub spider_x: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct Group {
    pub name: String,
    #[serde(rename = "type")]
    pub kind: GroupKind,
    pub proxies: Vec<String>,
    #[serde(default = "test_url")]
    pub url: String,
    #[serde(default = "interval")]
    pub interval: u64,
    #[serde(default = "tolerance")]
    pub tolerance: u64,
}
fn test_url() -> String {
    "https://www.gstatic.com/generate_204".into()
}
fn interval() -> u64 {
    300
}
fn tolerance() -> u64 {
    50
}
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum GroupKind {
    Select,
    UrlTest,
}

fn default_geoip_code() -> String {
    "CN".into()
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct FallbackFilter {
    #[serde(default = "yes")]
    pub geoip: bool,
    #[serde(default = "default_geoip_code")]
    pub geoip_code: String,
    #[serde(default)]
    pub geosite: Vec<String>,
    #[serde(default)]
    pub ipcidr: Vec<String>,
    #[serde(default)]
    pub domain: Vec<String>,
}
impl Default for FallbackFilter {
    fn default() -> Self {
        Self {
            geoip: true,
            geoip_code: "CN".into(),
            geosite: vec![],
            ipcidr: vec![],
            domain: vec![],
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum FakeIpFilterMode {
    #[default]
    Blacklist,
    Whitelist,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct Dns {
    pub enable: bool,
    pub listen: String,
    pub nameserver: Vec<String>,
    pub default_nameserver: Vec<String>,
    pub enhanced_mode: String,
    pub fake_ip_range: ipnet::Ipv4Net,
    pub fake_ip_range6: ipnet::Ipv6Net,
    pub fake_ip_filter: Vec<String>,
    pub ipv6: bool,
    pub proxy_server_nameserver: Vec<String>,
    pub nameserver_policy: std::collections::BTreeMap<String, Strings>,
    pub fallback: Vec<String>,
    pub fallback_filter: FallbackFilter,
    pub direct_nameserver: Vec<String>,
    pub respect_rules: bool,
    pub fake_ip_filter_mode: FakeIpFilterMode,
    pub prefer_h3: bool,
    pub use_system_hosts: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ecs: Option<String>,
    pub ecs_override: bool,
}
impl Default for Dns {
    fn default() -> Self {
        Self {
            enable: false,
            listen: "127.0.0.1:1053".into(),
            nameserver: vec!["https://1.1.1.1/dns-query".into()],
            default_nameserver: vec!["1.1.1.1".into()],
            enhanced_mode: "fake-ip".into(),
            fake_ip_range: "198.18.0.0/16".parse().unwrap(),
            fake_ip_range6: "fdfe:dcba:9876::/64".parse().unwrap(),
            fake_ip_filter: vec!["localhost".into(), "*.local".into()],
            ipv6: true,
            proxy_server_nameserver: vec![],
            nameserver_policy: Default::default(),
            fallback: vec![],
            fallback_filter: FallbackFilter::default(),
            direct_nameserver: vec![],
            respect_rules: false,
            fake_ip_filter_mode: FakeIpFilterMode::default(),
            prefer_h3: false,
            use_system_hosts: false,
            ecs: None,
            ecs_override: false,
        }
    }
}
impl Dns {
    /// Fake-IP ranges in use that Chrome counts as the local network (Local
    /// Network Access, Chromium's ip_address_space_util.cc): a public page
    /// fetching a name answered from them is blocked unless the user allows
    /// local access, which App Store Connect's login, for one, never asks.
    pub fn browser_local_fake_ranges(&self, ipv6: bool) -> Vec<ipnet::IpNet> {
        const LOCAL: [&str; 13] = [
            "0.0.0.0/8",
            "10.0.0.0/8",
            "100.64.0.0/10",
            "127.0.0.0/8",
            "169.254.0.0/16",
            "172.16.0.0/12",
            "192.168.0.0/16",
            "::1/128",
            "fc00::/7",
            "fe80::/10",
            "fec0::/10",
            "2001:db8::/32",
            "3fff::/20",
        ];
        if !self.enable || self.enhanced_mode != "fake-ip" {
            return Vec::new();
        }
        let mut ranges = vec![ipnet::IpNet::V4(self.fake_ip_range)];
        if ipv6 && self.ipv6 {
            ranges.push(ipnet::IpNet::V6(self.fake_ip_range6));
        }
        ranges.retain(|range| {
            LOCAL.iter().any(|local| {
                let local: ipnet::IpNet = local.parse().unwrap();
                local.contains(&range.network()) || range.contains(&local.network())
            })
        });
        ranges
    }
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct Tun {
    pub enable: bool,
    pub stack: String,
    pub device: String,
    pub auto_route: bool,
    pub auto_dns: bool,
    pub auto_detect_interface: bool,
    pub interface: Option<String>,
    pub mtu: u16,
    pub route_exclude_address: Vec<ipnet::IpNet>,
    pub dns_hijack: Vec<String>,
    /// TCP congestion control for TUN connections: cubic, reno, bbr or bbr3.
    /// `cubic`/`reno` apply when smoltcp handles TCP. Native TCP uses the host
    /// kernel's controller. If unset, smoltcp uses no congestion controller.
    pub congestion_controller: Option<String>,
}
impl Default for Tun {
    fn default() -> Self {
        Self {
            enable: false,
            stack: "mixed".into(),
            device: "clyntis".into(),
            auto_route: true,
            auto_dns: false,
            auto_detect_interface: true,
            interface: None,
            mtu: 1500,
            route_exclude_address: vec![],
            dns_hijack: vec!["any:53".into()],
            congestion_controller: None,
        }
    }
}

impl Config {
    /// Keeps the implemented outbounds (VLESS, Hysteria2 and Tailscale).
    pub fn retain_vless(&mut self) -> Result<()> {
        let supported = |p: &Proxy| {
            matches!(
                p.kind,
                ProxyKind::Vless | ProxyKind::Hysteria2 | ProxyKind::Tailscale
            )
        };
        let removed: HashSet<_> = self
            .proxies
            .iter()
            .filter(|p| !supported(p))
            .map(|p| p.name.clone())
            .collect();
        self.proxies.retain(supported);
        for group in &mut self.proxy_groups {
            group.proxies.retain(|p| !removed.contains(p));
            if group.proxies.is_empty() {
                group.proxies.push("REJECT".into());
            }
        }
        for raw in &mut self.rules {
            let r = rule::Rule::parse(raw)?;
            if removed.contains(&r.target) {
                let suffix = if r.no_resolve { ",no-resolve" } else { "" };
                let end = raw.len() - suffix.len() - r.target.len();
                *raw = format!("{}REJECT{suffix}", &raw[..end]);
            }
        }
        self.validate()
    }
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        Self::parse_with_external_networks(bytes, |_| false)
    }
    /// Validate a source profile before the app supplies its global network definitions.
    /// The returned configuration contains only networks defined by the profile.
    pub fn parse_with_external_networks(
        bytes: &[u8],
        external: impl Fn(&str) -> bool,
    ) -> Result<Self> {
        ensure!(
            bytes.len() <= 16 * 1024 * 1024,
            "configuration exceeds 16 MiB"
        );
        let de = serde_yaml::Deserializer::from_slice(bytes);
        let mut cfg: Self = serde_path_to_error::deserialize(de)
            .context("invalid or unsupported configuration field")?;
        fn listen(value: &str) -> String {
            if value.starts_with(':') {
                format!("0.0.0.0{value}")
            } else if let Some(port) = value.strip_prefix("localhost:") {
                format!("127.0.0.1:{port}")
            } else if let Some(port) = value.strip_prefix("*:") {
                format!("0.0.0.0:{port}")
            } else {
                value.into()
            }
        }
        cfg.external_controller = cfg.external_controller.as_deref().map(listen);
        cfg.dns.listen = listen(&cfg.dns.listen);
        // The top-level Clash option wins when explicitly present, including
        // `info`; otherwise the nested logging option remains supported.
        let presence = serde_yaml::from_slice::<Option<auto::Presence>>(bytes)?.unwrap_or_default();
        if presence.log_level.is_some() {
            cfg.log.log_level.clone_from(&cfg.log_level);
        } else {
            cfg.log_level.clone_from(&cfg.log.log_level);
        }
        auto::apply_defaults_from_presence(&mut cfg, &presence);
        cfg.validate_with_external_networks(external)?;
        Ok(cfg)
    }
    pub fn validate(&self) -> Result<()> {
        self.validate_with_external_networks(|_| false)
    }
    pub fn validate_with_external_networks(&self, external: impl Fn(&str) -> bool) -> Result<()> {
        self.adblock.validate()?;
        self.rewrite.validate()?;
        ensure!(
            self.internal_allow_native_profile && self.global_client_fingerprint == "native"
                || [
                    "chrome",
                    "firefox",
                    "safari",
                    "ios",
                    "android",
                    "edge",
                    "360",
                    "qq",
                    "random",
                    "randomized"
                ]
                .contains(&self.global_client_fingerprint.as_str()),
            if self.global_client_fingerprint == "rustls" {
                "global-client-fingerprint 'rustls' is unavailable; use a BoringSSL browser profile"
            } else {
                "unknown global-client-fingerprint"
            }
        );
        ensure!(
            ["debug", "info", "warning", "error", "silent"].contains(&self.log_level.as_str()),
            "invalid log-level"
        );
        ensure!(self.log.max_size > 0, "log.max-size must be positive");
        let mut names: HashSet<&str> = HashSet::from(["DIRECT", "REJECT", "GLOBAL"]);
        for (index, p) in self.proxies.iter().enumerate() {
            ensure!(
                !p.name.is_empty() && names.insert(&p.name),
                "duplicate/reserved proxy name: {}",
                p.name
            );
            let has_hy2_ports = p.kind == ProxyKind::Hysteria2
                && p.ports.as_deref().is_some_and(|s| !s.trim().is_empty());
            ensure!(
                p.kind == ProxyKind::Tailscale
                    || (!p.server.is_empty() && (p.port != 0 || has_hy2_ports)),
                "proxy {}: server/port required",
                p.name
            );
            ensure!(
                p.kind == ProxyKind::Tailscale || p.tailscale == TailscaleOptions::default(),
                "proxy {}: tailscale options require type: tailscale",
                p.name
            );
            ensure!(
                p.kind == ProxyKind::Vless || p.encryption.is_none(),
                "proxies[{index}].encryption requires type: vless"
            );
            ensure!(
                p.kind != ProxyKind::Vless
                    || ["tcp", "raw", "ws", "grpc"].contains(&p.network.as_str()),
                "proxy {}: VLESS network must be tcp, raw, ws, or grpc",
                p.name
            );
            match p.kind {
                ProxyKind::Vless => {
                    if let Some(enc) = &p.encryption {
                        validate_vless_encryption(enc)
                            .with_context(|| format!("proxies[{index}].encryption"))?;
                    }
                    ensure!(
                        p.client_fingerprint.as_deref().is_none_or(|v| (self
                            .internal_allow_native_profile
                            && v == "native")
                            || [
                                "firefox",
                                "chrome",
                                "safari",
                                "ios",
                                "android",
                                "edge",
                                "360",
                                "qq",
                                "random",
                                "randomized"
                            ]
                            .contains(&v)),
                        "proxies[{index}].client-fingerprint: unknown TLS profile"
                    );
                    ensure!(
                        p.alpn.iter().all(|v| !v.is_empty() && v.len() <= 255),
                        "proxies[{index}].alpn: entries must be 1..255 bytes"
                    );
                    if let Some(fp) = &p.fingerprint {
                        parse_sha256_fingerprint(fp)
                            .with_context(|| format!("proxies[{index}].fingerprint"))?;
                    }
                    if let Some(ech) = &p.ech_opts {
                        validate_ech_opts(ech)
                            .with_context(|| format!("proxies[{index}].ech-opts"))?;
                    }
                    ensure!(p.uuid.is_some(), "proxy {}: uuid required", p.name);
                    ensure!(
                        p.flow.is_empty()
                            || matches!(
                                p.flow.as_str(),
                                "xtls-rprx-vision" | "xtls-rprx-vision-udp443"
                            ),
                        "unsupported flow for {}",
                        p.name
                    );
                    ensure!(
                        p.flow.is_empty() || matches!(p.network.as_str(), "tcp" | "raw"),
                        "Vision only supports network tcp or raw"
                    );
                    ensure!(
                        p.ws_opts.max_early_data <= 65535,
                        "proxies[{index}].ws-opts.max-early-data is too large"
                    );
                    ensure!(
                        !p.ws_opts.v2ray_http_upgrade_fast_open || p.ws_opts.v2ray_http_upgrade,
                        "proxies[{index}].ws-opts fast-open requires v2ray-http-upgrade"
                    );
                    ensure!(
                        p.network == "ws" || p.ws_opts == WsOptions::default(),
                        "proxies[{index}].ws-opts requires network: ws"
                    );
                    ensure!(
                        p.grpc_opts.max_connections <= 1024,
                        "proxies[{index}].grpc-opts.max-connections is too large"
                    );
                    ensure!(
                        p.grpc_opts.min_streams <= 65535,
                        "proxies[{index}].grpc-opts.min-streams is too large"
                    );
                    ensure!(
                        p.grpc_opts.max_streams <= 65535,
                        "proxies[{index}].grpc-opts.max-streams is too large"
                    );
                    ensure!(
                        p.grpc_opts.max_streams == 0
                            || (p.grpc_opts.max_connections == 0 && p.grpc_opts.min_streams == 0),
                        "proxies[{index}].grpc-opts.max-streams conflicts with max-connections/min-streams"
                    );
                    ensure!(
                        p.grpc_opts.min_streams == 0 || p.grpc_opts.max_connections > 0,
                        "proxies[{index}].grpc-opts.min-streams requires max-connections"
                    );
                    ensure!(
                        p.network == "grpc" || p.grpc_opts == GrpcOptions::default(),
                        "proxies[{index}].grpc-opts requires network: grpc"
                    );
                    let has_vless_encryption =
                        p.encryption.as_deref().map(str::trim).is_some_and(|enc| {
                            !enc.is_empty() && !enc.eq_ignore_ascii_case("none")
                        });
                    ensure!(
                        p.flow.is_empty()
                            || p.tls
                            || p.reality_opts.is_some()
                            || has_vless_encryption,
                        "Vision requires TLS 1.3 or VLESS encryption"
                    );
                    if let Some(r) = &p.reality_opts {
                        ensure!(
                            decode_reality_base64(&r.public_key)
                                .is_ok_and(|bytes| bytes.len() == 32),
                            "reality public-key must be 32 bytes"
                        );
                        ensure!(
                            r.short_id.len() <= 16
                                && r.short_id.len() % 2 == 0
                                && r.short_id.bytes().all(|b| b.is_ascii_hexdigit()),
                            "invalid reality short-id"
                        );
                        if let Some(pqv) =
                            r.mldsa65_verify.as_deref().filter(|s| !s.trim().is_empty())
                        {
                            ensure!(
                                decode_reality_base64(pqv).is_ok_and(|bytes| bytes.len() == 1952),
                                "reality mldsa65-verify must be 1952 bytes"
                            );
                        }
                        if let Some(spx) = r.spider_x.as_deref().filter(|s| !s.is_empty()) {
                            ensure!(
                                spx.starts_with('/')
                                    && !spx
                                        .bytes()
                                        .any(|b| b.is_ascii_control() || b.is_ascii_whitespace()),
                                "invalid reality spider-x"
                            );
                        }
                    }
                    if let Some(enc) = &p.packet_encoding {
                        ensure!(
                            enc == "xudp" || enc.is_empty(),
                            "unsupported packet-encoding"
                        );
                    }
                    ensure!(
                        !p.disable_loss_compensation,
                        "proxies[{index}].disable-loss-compensation is only valid for hysteria2 proxies"
                    );
                    ensure!(
                        p.congestion.is_none(),
                        "proxies[{index}].congestion is only valid for hysteria2 proxies"
                    );
                }
                ProxyKind::Hysteria2 => {
                    ensure!(
                        !p.password.is_empty() || !p.auth_str.is_empty(),
                        "proxy {}: password or auth-str required",
                        p.name
                    );
                    match p.obfs.as_deref().map(str::trim) {
                        None | Some("") | Some("none") => {}
                        Some("salamander") => {
                            ensure!(
                                !p.obfs_password.is_empty(),
                                "proxy {}: obfs-password required for salamander obfs",
                                p.name
                            );
                        }
                        Some(other) => {
                            bail!(
                                "proxy {}: unsupported obfs {other:?} (only salamander or none supported)",
                                p.name
                            );
                        }
                    }
                    ensure!(
                        p.client_fingerprint.as_deref().is_none_or(|v| (self
                            .internal_allow_native_profile
                            && v == "native")
                            || [
                                "firefox",
                                "chrome",
                                "safari",
                                "ios",
                                "android",
                                "edge",
                                "360",
                                "qq",
                                "random",
                                "randomized"
                            ]
                            .contains(&v)),
                        "proxies[{index}].client-fingerprint: unknown TLS profile"
                    );
                    ensure!(
                        p.alpn.iter().all(|v| !v.is_empty() && v.len() <= 255),
                        "proxies[{index}].alpn: entries must be 1..255 bytes"
                    );
                    if let Some(fp) = &p.fingerprint {
                        parse_sha256_fingerprint(fp)
                            .with_context(|| format!("proxies[{index}].fingerprint"))?;
                    }
                    if let Some(ech) = &p.ech_opts {
                        validate_ech_opts(ech)
                            .with_context(|| format!("proxies[{index}].ech-opts"))?;
                    }
                    port_list(p)?;
                    duration_seconds(&p.hop_interval)?;
                    for value in [&p.up, &p.down].into_iter().flatten() {
                        bandwidth(value)?;
                    }
                    if let Some(cwnd) = p.cwnd {
                        ensure!(cwnd > 0, "proxies[{index}].cwnd must be positive");
                    }
                    if let Some(mtu) = p.udp_mtu {
                        ensure!(mtu >= 1200, "proxies[{index}].udp-mtu must be 1200..=65535");
                    }
                    if let Some(w) = p.initial_stream_receive_window {
                        ensure!(
                            w > 0,
                            "proxies[{index}].initial-stream-receive-window must be positive"
                        );
                    }
                    if let Some(w) = p.max_stream_receive_window {
                        ensure!(
                            w > 0,
                            "proxies[{index}].max-stream-receive-window must be positive"
                        );
                    }
                    if let (Some(init), Some(max)) =
                        (p.initial_stream_receive_window, p.max_stream_receive_window)
                    {
                        ensure!(
                            init <= max,
                            "proxies[{index}].initial-stream-receive-window must not exceed max-stream-receive-window"
                        );
                    }
                    if let Some(w) = p.initial_connection_receive_window {
                        ensure!(
                            w > 0,
                            "proxies[{index}].initial-connection-receive-window must be positive"
                        );
                    }
                    if let Some(w) = p.max_connection_receive_window {
                        ensure!(
                            w > 0,
                            "proxies[{index}].max-connection-receive-window must be positive"
                        );
                    }
                    if let (Some(init), Some(max)) = (
                        p.initial_connection_receive_window,
                        p.max_connection_receive_window,
                    ) {
                        ensure!(
                            init <= max,
                            "proxies[{index}].initial-connection-receive-window must not exceed max-connection-receive-window"
                        );
                    }
                    if let Some(congestion) = &p.congestion {
                        let c = congestion.trim().to_ascii_lowercase();
                        ensure!(
                            matches!(c.as_str(), "" | "brutal" | "bbr" | "force-brutal"),
                            "proxies[{index}].congestion: unsupported value `{congestion}` (expected brutal, bbr, or force-brutal)"
                        );
                    }
                }
                ProxyKind::Trojan => {
                    bail!("proxy `{}`: trojan outbound is not supported", p.name);
                }
                ProxyKind::Tailscale => {
                    let t = &p.tailscale;
                    if let Some(url) = &t.control_url {
                        validate_tailscale_control_url(url)
                            .with_context(|| format!("proxy {}: invalid control-url", p.name))?;
                    }
                    if let Some(dir) = &t.state_dir {
                        // Downloaded profiles run as root in TUN mode: keep the
                        // node state inside the configuration directory.
                        ensure!(
                            !dir.is_empty()
                                && !std::path::Path::new(dir).is_absolute()
                                && !dir.starts_with(['/', '\\', '~'])
                                && !dir.contains(':')
                                && !dir.split(['/', '\\']).any(|part| part == ".."),
                            "proxy {}: state-dir must be a relative path inside the configuration directory",
                            p.name
                        );
                    }
                    if let Some(hostname) = &t.hostname {
                        // {os} and {device} are filled in on each device.
                        let literal = hostname.replace("{os}", "os").replace("{device}", "device");
                        ensure!(
                            !literal.is_empty()
                                && literal.len() <= 63
                                && literal
                                    .bytes()
                                    .all(|b| b.is_ascii_alphanumeric() || b == b'-'),
                            "proxy {}: hostname must be a DNS label (with optional {{os}} and {{device}})",
                            p.name
                        );
                    }
                    let mut ports = HashSet::new();
                    for rule in t.serve.iter().flatten() {
                        ensure!(
                            rule.port != 0 && !TAILSCALE_EPHEMERAL_PORTS.contains(&rule.port),
                            "proxy {}: serve port {} must be 1-49151 or 65001-65535 (49152-65000 are the node's outbound ports)",
                            p.name,
                            rule.port
                        );
                        ensure!(
                            ports.insert(rule.port),
                            "proxy {}: serve port {} is listed twice",
                            p.name,
                            rule.port
                        );
                        // Never a relay into the LAN or the internet.
                        ensure!(
                            rule.to.port() != 0
                                && (rule.to.ip().is_loopback()
                                    || std::net::UdpSocket::bind((rule.to.ip(), 0)).is_ok()),
                            "proxy {}: serve to {} must be a port on this device (127.0.0.1 or a local address)",
                            p.name,
                            rule.to
                        );
                        ensure!(
                            rule.allow
                                .iter()
                                .flatten()
                                .all(|peer| !peer.trim().is_empty()),
                            "proxy {}: serve allow entries must not be empty",
                            p.name
                        );
                    }
                }
            }
        }
        for g in &self.proxy_groups {
            ensure!(
                !g.name.is_empty() && names.insert(&g.name),
                "duplicate/reserved group name: {}",
                g.name
            );
            ensure!(!g.proxies.is_empty(), "empty group {}", g.name);
            ensure!(g.interval > 0, "group interval must be positive");
        }
        for p in &self.proxies {
            if let Some(via) = &p.dialer_proxy {
                ensure!(
                    via != &p.name && via != "GLOBAL" && names.contains(via.as_str()),
                    "proxy {}: unknown dialer-proxy {via}",
                    p.name
                );
            }
        }
        let groups: HashMap<&str, &Group> = self
            .proxy_groups
            .iter()
            .map(|g| (g.name.as_str(), g))
            .collect();
        fn visit<'a>(
            name: &'a str,
            groups: &HashMap<&'a str, &'a Group>,
            names: &HashSet<&str>,
            path: &mut HashSet<&'a str>,
        ) -> Result<()> {
            ensure!(
                names.contains(name) && name != "GLOBAL",
                "unknown or invalid group target: {name}"
            );
            if let Some(g) = groups.get(name) {
                ensure!(path.insert(name), "cyclic group: {name}");
                for child in &g.proxies {
                    visit(child, groups, names, path)?;
                }
                path.remove(name);
            }
            Ok(())
        }
        for g in &self.proxy_groups {
            visit(&g.name, &groups, &names, &mut HashSet::new())?;
        }
        for (i, raw) in self.rules.iter().enumerate() {
            let rule = rule::Rule::parse(raw).with_context(|| format!("rules[{i}]"))?;
            ensure!(
                names.contains(rule.target.as_str()),
                "rules[{i}]: unknown target {}",
                rule.target
            );
            let mut unknown = None;
            rule.matcher.networks(&mut |network| {
                if !self.networks.contains_key(&network.name) && !external(&network.name) {
                    unknown = Some(network.name.clone());
                }
            });
            if let Some(name) = unknown {
                bail!("rules[{i}]: NETWORK-NAME {name:?} is not defined in networks");
            }
            let mut refs = vec![];
            rule.matcher.references(&mut refs);
            for (kind, name) in refs {
                if kind == "rule-set" {
                    ensure!(
                        self.rule_providers.contains_key(&name),
                        "rules[{i}]: unknown rule provider"
                    );
                }
            }
        }
        for p in self.rule_providers.values() {
            ensure!(
                ["http", "file", "inline"].contains(&p.kind.as_str()),
                "invalid rule provider type"
            );
            ensure!(
                ["domain", "ipcidr", "classical"].contains(&p.behavior.as_str()),
                "invalid rule provider behavior"
            );
            ensure!(
                ["yaml", "text"].contains(&p.format.as_str()),
                "invalid rule provider format"
            );
            ensure!(
                p.kind == "inline" || !p.path.is_empty(),
                "rule provider path is required"
            );
            ensure!(
                p.kind != "http" || p.url.starts_with("https://") || p.url.starts_with("http://"),
                "HTTP rule provider URL is required"
            );
        }
        ensure!(
            self.geo_update_interval > 0 && self.geo_update_interval <= 8760,
            "invalid geo-update-interval"
        );
        ensure!(
            ["strict", "always", "off"].contains(&self.find_process_mode.as_str()),
            "invalid find-process-mode"
        );
        ensure!(
            ["gvisor", "system", "mixed", "mips"].contains(&self.tun.stack.as_str()),
            "invalid tun.stack"
        );
        if let Some(controller) = &self.tun.congestion_controller {
            ensure!(
                ["cubic", "reno", "bbr", "bbr3"].contains(&controller.as_str()),
                "invalid tun.congestion-controller (cubic, reno, bbr or bbr3)"
            );
        }
        ensure!(
            self.ntp.interval > 0 && self.ntp.port > 0,
            "invalid NTP interval/port"
        );
        for (protocol, sniff) in &self.sniffer.sniff {
            ensure!(
                ["HTTP", "TLS", "QUIC"].contains(&protocol.as_str()),
                "only HTTP/TLS/QUIC sniffing is supported"
            );
            for port in &sniff.ports {
                port.bounds()?;
            }
        }
        for value in self.dns.nameserver_policy.values() {
            ensure!(!value.values().is_empty(), "empty DNS policy upstreams");
            ensure!(
                value.values().iter().all(|server| dns_upstream(server)),
                "unsupported DNS policy upstream"
            );
        }
        for (name, network) in &self.networks {
            network.validate(name)?;
        }
        for (index, entry) in self.network_overrides.iter().enumerate() {
            let (name, _) = entry.target();
            ensure!(
                self.networks.contains_key(name) || external(name),
                "network-overrides[{index}].network: no network named {name:?} in networks"
            );
            for value in entry.nameserver_policy.values() {
                ensure!(
                    !value.values().is_empty(),
                    "network-overrides[{index}].nameserver-policy: empty upstreams"
                );
                ensure!(
                    value.values().iter().all(|server| dns_upstream(server)),
                    "network-overrides[{index}].nameserver-policy: unsupported upstream"
                );
            }
            for (host, value) in &entry.hosts {
                ensure!(
                    !value.values().is_empty(),
                    "network-overrides[{index}].hosts.{host} is empty"
                );
            }
        }
        ensure!(
            ["fake-ip", "redir-host"].contains(&self.dns.enhanced_mode.as_str()),
            "unsupported dns.enhanced-mode"
        );
        ensure!(
            self.dns.fake_ip_range.prefix_len() <= 30,
            "dns.fake-ip-range prefix length must be <= 30 (at least 2 usable host addresses)"
        );
        ensure!(
            self.dns.fake_ip_range6.prefix_len() <= 126,
            "dns.fake-ip-range6 prefix length must be <= 126 (at least 2 usable host addresses)"
        );
        ensure!(
            !self.dns.nameserver.is_empty(),
            "dns.nameserver cannot be empty"
        );
        ensure!(
            self.dns
                .nameserver
                .iter()
                .chain(&self.dns.default_nameserver)
                .chain(&self.dns.proxy_server_nameserver)
                .chain(&self.dns.fallback)
                .chain(&self.dns.direct_nameserver)
                .all(|server| dns_upstream(server)),
            "unsupported DNS upstream scheme"
        );
        for (i, cidr) in self.dns.fallback_filter.ipcidr.iter().enumerate() {
            cidr.trim()
                .parse::<ipnet::IpNet>()
                .with_context(|| format!("dns.fallback-filter.ipcidr[{i}]: invalid CIDR"))?;
        }
        if let Some(ecs) = &self.dns.ecs {
            let ecs = ecs.trim();
            ensure!(!ecs.is_empty(), "dns.ecs must not be empty");
            ecs.parse::<ipnet::IpNet>()
                .with_context(|| format!("dns.ecs: invalid IPv4/IPv6 CIDR {ecs:?}"))?;
        }
        ensure!(
            (1280..=9000).contains(&self.tun.mtu),
            "tun.mtu must be 1280..9000"
        );
        ensure!(
            self.internal_host_packet_io
                || !self.tun.enable
                || self.tun.auto_detect_interface
                || self.tun.interface.is_some(),
            "tun.interface is required when auto-detect-interface is disabled"
        );
        ensure!(
            !self.tun.device.is_empty()
                && self.tun.device.len() <= 128
                && !self.tun.device.chars().any(char::is_control),
            "invalid tun.device"
        );
        ensure!(
            self.tun.route_exclude_address.len() <= 1024,
            "tun.route-exclude-address limit is 1024"
        );
        for (index, value) in self.tun.dns_hijack.iter().enumerate() {
            let value = value
                .strip_prefix("tcp://")
                .or_else(|| value.strip_prefix("udp://"))
                .unwrap_or(value);
            let valid = if let Some(port) = value.strip_prefix("any:") {
                port.parse::<u16>().is_ok_and(|p| p != 0)
            } else {
                value
                    .parse::<std::net::SocketAddr>()
                    .is_ok_and(|a| a.port() != 0)
            };
            ensure!(valid, "tun.dns-hijack[{index}] must be any:port or IP:port");
        }
        for auth in &self.authentication {
            ensure!(
                auth.split_once(':')
                    .is_some_and(|(u, p)| !u.is_empty() && !p.is_empty()),
                "authentication must be user:password"
            );
        }
        if let Some(addr) = &self.external_controller {
            let addr: std::net::SocketAddr = addr
                .parse()
                .context("external-controller must be IP:port")?;
            ensure!(
                addr.ip().is_loopback() || !self.secret.is_empty(),
                "non-loopback controller requires secret"
            );
        }
        if self.bind_address != "*" {
            self.bind_address
                .parse::<IpAddr>()
                .context("bind-address must be an IP address or *")?;
        }
        Ok(())
    }
}

fn validate_tailscale_control_url(url: &str) -> Result<()> {
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
        .ok_or_else(|| anyhow::anyhow!("control-url must use http:// or https://"))?;
    ensure!(
        !url.bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace()),
        "control-url must not contain whitespace or control characters"
    );
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let hostport = authority.rsplit_once('@').map_or(authority, |(_, hp)| hp);
    let host = if let Some(after_bracket) = hostport.strip_prefix('[') {
        let (v6, tail) = after_bracket
            .split_once(']')
            .ok_or_else(|| anyhow::anyhow!("control-url has unclosed IPv6 host"))?;
        if !tail.is_empty() {
            let port_str = tail
                .strip_prefix(':')
                .ok_or_else(|| anyhow::anyhow!("control-url has invalid host/port"))?;
            let port: u16 = port_str.parse().context("control-url has invalid port")?;
            ensure!(port > 0, "control-url port must be 1..65535");
        }
        v6
    } else if let Some((h, port_str)) = hostport.rsplit_once(':') {
        let port: u16 = port_str.parse().context("control-url has invalid port")?;
        ensure!(port > 0, "control-url port must be 1..65535");
        h
    } else {
        hostport
    };
    ensure!(!host.is_empty(), "control-url host must not be empty");
    Ok(())
}

fn dns_upstream(value: &str) -> bool {
    !value.is_empty()
        && (!value.contains("://")
            || ["udp://", "tcp://", "tls://", "https://", "quic://", "h3://"]
                .iter()
                .any(|prefix| value.starts_with(prefix)))
}

pub fn duration_seconds(value: &str) -> Result<u64> {
    let (digits, mul) = if let Some(s) = value.strip_suffix('s') {
        (s, 1)
    } else if let Some(s) = value.strip_suffix('m') {
        (s, 60)
    } else {
        (value, 1)
    };
    let n = digits
        .parse::<u64>()?
        .checked_mul(mul)
        .context("duration overflow")?;
    ensure!(n >= 5, "hop interval must be at least 5s");
    Ok(n)
}
pub fn bandwidth(value: &str) -> Result<u64> {
    let v = value.trim();
    ensure!(!v.is_empty(), "invalid bandwidth");
    let (number, bytes_per_unit) =
        if let Some(n) = v.strip_suffix("GBps").or_else(|| v.strip_suffix("gBps")) {
            (n, 1_000_000_000.0)
        } else if let Some(n) = v.strip_suffix("MBps").or_else(|| v.strip_suffix("mBps")) {
            (n, 1_000_000.0)
        } else if let Some(n) = v.strip_suffix("KBps").or_else(|| v.strip_suffix("kBps")) {
            (n, 1_000.0)
        } else if let Some(n) = v.strip_suffix("Bps") {
            (n, 1.0)
        } else if let Some(n) = v.strip_suffix("Gbps").or_else(|| v.strip_suffix("gbps")) {
            (n, 1_000_000_000.0 / 8.0)
        } else if let Some(n) = v.strip_suffix("Mbps").or_else(|| v.strip_suffix("mbps")) {
            (n, 1_000_000.0 / 8.0)
        } else if let Some(n) = v.strip_suffix("Kbps").or_else(|| v.strip_suffix("kbps")) {
            (n, 1_000.0 / 8.0)
        } else if let Some(n) = v.strip_suffix("bps") {
            (n, 1.0 / 8.0)
        } else {
            (v, 1_000_000.0 / 8.0)
        };
    let raw = number.trim().parse::<f64>()?;
    ensure!(raw.is_finite() && raw >= 0.0, "invalid bandwidth");
    if raw == 0.0 {
        return Ok(0);
    }
    let rate = raw * bytes_per_unit;
    ensure!(
        rate.is_finite() && (1.0..=1e12).contains(&rate),
        "invalid bandwidth"
    );
    Ok(rate as u64)
}
pub fn parse_ports(spec: &str) -> Result<Vec<u16>> {
    let mut output = Vec::new();
    for part in spec.split(',') {
        let (lo, hi) = if let Some((a, b)) = part.trim().split_once('-') {
            (a.trim().parse::<u16>()?, b.trim().parse::<u16>()?)
        } else {
            let n = part.trim().parse::<u16>()?;
            (n, n)
        };
        ensure!(lo > 0 && lo <= hi, "invalid port range");
        output.extend(lo..=hi);
        ensure!(output.len() <= 65535, "too many hopping ports");
    }
    if output.is_empty() {
        bail!("empty port list");
    }
    Ok(output)
}
pub fn port_list(proxy: &Proxy) -> Result<Vec<u16>> {
    if let Some(ports) = proxy
        .ports
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return parse_ports(ports);
    }
    ensure!(proxy.port > 0, "port must be 1..65535");
    Ok(vec![proxy.port])
}

#[cfg(test)]
mod tests {
    #[test]
    fn flags_fake_ip_ranges_chrome_treats_as_local() {
        let parse = |yaml: &str| super::Config::parse(yaml.as_bytes()).unwrap();
        let local = |config: &super::Config| {
            config
                .dns
                .browser_local_fake_ranges(config.ipv6)
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
        };
        // The default IPv6 range is a unique local address.
        let config = parse("dns: {enable: true}\n");
        assert_eq!(local(&config), ["fdfe:dcba:9876::/64"]);
        // Answered only when IPv6 is on.
        assert!(local(&parse("ipv6: false\ndns: {enable: true}\n")).is_empty());
        assert!(local(&parse("dns: {enable: true, ipv6: false}\n")).is_empty());
        let config = parse(
            "dns: {enable: true, fake-ip-range: 28.0.0.1/8, fake-ip-range6: '2001:2::/48'}\n",
        );
        assert!(local(&config).is_empty());
        let config = parse("dns: {enable: true, ipv6: false, fake-ip-range: 100.64.0.0/16}\n");
        assert_eq!(local(&config), ["100.64.0.0/16"]);
        // Not in fake-ip mode: no fake addresses at all.
        assert!(local(&parse("dns: {enable: true, enhanced-mode: redir-host}\n")).is_empty());
    }

    #[test]
    fn accepts_mihomo_1_19_31_and_1_19_32_options() {
        let yaml = br#"
tun:
  stack: mips
  congestion-controller: cubic
proxies:
  - name: r
    type: vless
    server: example.com
    port: 443
    uuid: 11111111-1111-4111-8111-111111111111
    network: tcp
    tls: true
    servername: example.com
    reality-opts:
      public-key: e06Qm75__kTEZaIgA31gjuNYl9Me-XLwf3SJLLD3PxM
      support-x25519mlkem768: false
rules: ['MATCH,DIRECT']
"#;
        let config = Config::parse(yaml).unwrap();
        assert_eq!(config.tun.congestion_controller.as_deref(), Some("cubic"));
        let reality = config.proxies[0].reality_opts.as_ref().unwrap();
        assert_eq!(reality.short_id, "");
        assert_eq!(reality.support_x25519mlkem768, Some(false));
        let bad = String::from_utf8_lossy(yaml).replace("cubic", "vegas");
        assert!(Config::parse(bad.as_bytes()).is_err());
    }

    use super::*;
    #[test]
    fn packet_host_interface_exemption_cannot_be_enabled_by_yaml() {
        assert!(Config::parse(b"internal-host-packet-io: true\n").is_err());
        assert!(Config::parse(b"tun: {enable: true, auto-detect-interface: false}\n").is_err());
        let config = Config::parse(b"{}\n").unwrap();
        assert!(!config.internal_host_packet_io);
        assert!(
            serde_json::to_value(config)
                .unwrap()
                .get("internal-host-packet-io")
                .is_none()
        );
    }
    #[test]
    fn defaults_and_logging() {
        let cfg = Config::parse(b"log:\n  log-level: debug\n  log-path: logs/meta.log\n").unwrap();
        assert_eq!(cfg.log_level, "debug");
        assert_eq!(cfg.log.max_size, 10);
        let cfg = Config::parse(b"log-level: warning\nlog:\n  log-level: debug\n").unwrap();
        assert_eq!(cfg.log.log_level, "warning");
        let cfg = Config::parse(b"log-level: info\nlog:\n  log-level: debug\n").unwrap();
        assert_eq!(cfg.log.log_level, "info");
        assert!(Config::parse(b"dns:\n  nameserver: [tls://1.1.1.1]\n").is_ok());
        assert!(
            Config::parse(b"dns:\n  nameserver: [quic://1.1.1.1, h3://dns.google/dns-query]\n")
                .is_ok()
        );
        assert!(Config::parse(b"dns:\n  nameserver: [ftp://1.1.1.1]\n").is_err());
    }
    #[test]
    fn reject_unknown_and_cycles() {
        assert!(Config::parse(b"proxy-providers: {}\n").is_err());
        assert!(Config::parse(b"proxy-groups:\n- {name: a, type: select, proxies: [b]}\n- {name: b, type: select, proxies: [a]}\n").is_err());
        assert!(Config::parse(b"rules: [MATCH,missing]\n").is_err());
    }
    #[test]
    fn vless_options_are_explicit() {
        let base = "proxies:\n- name: test\n  type: vless\n  server: localhost\n  port: 443\n  uuid: 11223344-5566-7788-99aa-bbccddeeff00\n";
        let config = Config::parse(format!("{base}  packet-encoding: xudp\n").as_bytes()).unwrap();
        assert_eq!(config.proxies[0].packet_encoding.as_deref(), Some("xudp"));
        assert!(Config::parse(format!("{base}  client-fingerprint: firefox\n").as_bytes()).is_ok());
        let err =
            Config::parse(format!("{base}  client-fingerprint: invalid-profile\n").as_bytes())
                .unwrap_err();
        assert!(err.to_string().contains("proxies[0].client-fingerprint"));
        assert!(Config::parse(format!("{base}  flow: xtls-rprx-vision\n").as_bytes()).is_err());
        assert!(
            Config::parse(format!("{base}  packet-encoding: packetaddr\n").as_bytes()).is_err()
        );
        assert!(Config::parse(format!("{base}  ws-opts: {{path: /ws}}\n").as_bytes()).is_err());
        assert!(
            Config::parse(
                format!(
                    "{base}  network: grpc\n  grpc-opts: {{max-connections: 2, min-streams: 1, max-streams: 4}}\n"
                )
                .as_bytes()
            )
            .is_err()
        );
        assert!(
            Config::parse(
                format!("{base}  network: grpc\n  grpc-opts: {{min-streams: 1}}\n").as_bytes()
            )
            .is_err()
        );
        assert!(
            Config::parse(
                format!(
                    "{base}  network: grpc\n  grpc-opts: {{max-connections: 2, min-streams: 1}}\n"
                )
                .as_bytes()
            )
            .is_ok()
        );
        let mapped = Config::parse(
            b"proxies:\n- name: test\n  type: vless\n  server: localhost\n  port: 443\n  uuid: example\n",
        )
        .unwrap();
        assert_eq!(
            mapped.proxies[0].uuid.unwrap().to_string(),
            "feb54431-301b-52bb-a6dd-e1e93e81bb9e"
        );
        assert!(Config::parse(b"proxies:\n- name: test\n  type: vless\n  server: localhost\n  port: 443\n  uuid: ''\n").is_err());
    }

    #[test]
    fn rejects_trojan_outbound_at_validation() {
        let yaml = b"proxies:\n  - name: bad-trojan\n    type: trojan\n    server: example.com\n    port: 443\n    password: secret\n";
        let err = Config::parse(yaml).unwrap_err();
        assert!(
            err.to_string().contains("trojan outbound is not supported"),
            "{err:#}"
        );
    }

    #[test]
    fn validates_vless_encryption_spec() {
        use base64::Engine;
        let key32 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([0x11u8; 32]);
        let key1184 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([0x22u8; 1184]);
        let key16 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([0x33u8; 16]);
        let std_b64_plus = base64::engine::general_purpose::STANDARD.encode([0xfbu8; 32]);
        assert!(std_b64_plus.contains('+'));

        assert!(validate_vless_encryption("none").is_ok());
        assert!(
            validate_vless_encryption(&format!("mlkem768x25519plus.native.0rtt.{key32}")).is_ok()
        );
        assert!(
            validate_vless_encryption(&format!("mlkem768x25519plus.xorpub.1rtt.{key1184}")).is_ok()
        );
        assert!(
            validate_vless_encryption(&format!(
                "mlkem768x25519plus.random.1rtt.100-111-1111.75-0-111.50-0-3333.{key32}.{key1184}"
            ))
            .is_ok()
        );
        assert!(
            validate_vless_encryption(&format!("mlkem768x25519plus.native.0rtt.0-0-0.{key32}"))
                .is_ok()
        );

        for bad in [
            "",
            "aes-128-gcm",
            "mlkem768x25519plus.native.0rtt",
            &format!("mlkem768x25519plus.badmode.0rtt.{key32}"),
            &format!("mlkem768x25519plus.native.2rtt.{key32}"),
            &format!("mlkem768x25519plus.native.1rtt.101-0-100.{key32}"),
            &format!("mlkem768x25519plus.native.1rtt.100-500-100.{key32}"),
            &format!("mlkem768x25519plus.native.0rtt.{key16}"),
            &format!("mlkem768x25519plus.native.0rtt.{key32}.100-111-1111"),
            &format!("mlkem768x25519plus.native.0rtt.{key32}."),
            &format!("mlkem768x25519plus.native.0rtt.{std_b64_plus}"),
            "mlkem768x25519plus.native.1rtt.100-111-1111",
        ] {
            assert!(
                validate_vless_encryption(bad).is_err(),
                "should fail: {bad}"
            );
        }

        let yaml_ok = format!(
            "proxies:\n  - name: v\n    type: vless\n    server: example.com\n    port: 443\n    uuid: 11111111-1111-4111-8111-111111111111\n    encryption: mlkem768x25519plus.native.0rtt.{key32}\n"
        );
        let cfg = Config::parse(yaml_ok.as_bytes()).unwrap();
        assert_eq!(
            cfg.proxies[0].encryption.as_deref(),
            Some(format!("mlkem768x25519plus.native.0rtt.{key32}").as_str())
        );

        let yaml_hy2_enc = b"proxies:\n  - name: h\n    type: hysteria2\n    server: example.com\n    port: 443\n    password: secret\n    encryption: none\n";
        assert!(Config::parse(yaml_hy2_enc).is_err());
    }

    #[test]
    fn validates_tls_fingerprint_ca_and_ech_opts() {
        use base64::Engine;
        let raw_bytes = [0xabu8; 32];
        let hex64 = "ab".repeat(32);
        let colon_hex = vec!["AB"; 32].join(":");
        let b64_32 = base64::engine::general_purpose::STANDARD.encode(raw_bytes);
        let b64_url_32 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw_bytes);

        assert_eq!(parse_sha256_fingerprint(&hex64).unwrap(), raw_bytes);
        assert_eq!(parse_sha256_fingerprint(&colon_hex).unwrap(), raw_bytes);
        assert_eq!(parse_sha256_fingerprint(&b64_32).unwrap(), raw_bytes);
        assert_eq!(parse_sha256_fingerprint(&b64_url_32).unwrap(), raw_bytes);
        for bad in ["", "abcd", "zz".repeat(32).as_str(), "::ab", "ab::cd"] {
            assert!(parse_sha256_fingerprint(bad).is_err(), "{bad}");
        }

        let ech_cfg = base64::engine::general_purpose::STANDARD.encode(b"ech-config-bytes");
        let yaml = format!(
            "proxies:\n  - name: v\n    type: vless\n    server: example.com\n    port: 443\n    uuid: 11111111-1111-4111-8111-111111111111\n    tls: true\n    pinSHA256: '{colon_hex}'\n    ca: /etc/ssl/ca.pem\n    ca-str: '-----BEGIN CERTIFICATE-----'\n    ech-opts:\n      enable: true\n      config: '{ech_cfg}'\n      query-server-name: cloudflare-ech.com\n"
        );
        let cfg = Config::parse(yaml.as_bytes()).unwrap();
        let p = &cfg.proxies[0];
        assert_eq!(p.fingerprint.as_deref(), Some(colon_hex.as_str()));
        assert_eq!(p.ca.as_deref(), Some("/etc/ssl/ca.pem"));
        assert_eq!(p.ca_str.as_deref(), Some("-----BEGIN CERTIFICATE-----"));
        let ech = p.ech_opts.as_ref().unwrap();
        assert!(ech.enable);
        assert_eq!(ech.config.as_deref(), Some(ech_cfg.as_str()));
        assert_eq!(ech.query_server_name.as_deref(), Some("cloudflare-ech.com"));

        let bad_fp = yaml.replace(&colon_hex, "not-a-sha256");
        assert!(Config::parse(bad_fp.as_bytes()).is_err());
        let bad_ech = yaml.replace(&ech_cfg, "not!valid!base64!");
        assert!(Config::parse(bad_ech.as_bytes()).is_err());
    }

    #[test]
    fn validates_hysteria2_auth_str_obfs_and_bandwidth() {
        assert_eq!(bandwidth("100 Mbps").unwrap(), 12_500_000);
        assert_eq!(bandwidth("100 MBps").unwrap(), 100_000_000);
        assert_eq!(bandwidth("100 kbps").unwrap(), 12_500);
        assert_eq!(bandwidth("100 KBps").unwrap(), 100_000);
        assert_eq!(bandwidth("1 Gbps").unwrap(), 125_000_000);
        assert_eq!(bandwidth("1 GBps").unwrap(), 1_000_000_000);
        assert_eq!(bandwidth("800 bps").unwrap(), 100);
        assert_eq!(bandwidth("800 Bps").unwrap(), 800);
        assert_eq!(bandwidth("50").unwrap(), 6_250_000);
        assert_eq!(bandwidth("0").unwrap(), 0);
        assert_eq!(bandwidth("0 Mbps").unwrap(), 0);
        assert!(bandwidth("-10 Mbps").is_err());
        assert!(bandwidth("100 Foo").is_err());

        // auth-str must NOT bypass obfs, ports, hop-interval, bandwidth, client-fingerprint, or fingerprint checks.
        let ok_auth_str = b"proxies:\n  - name: h\n    type: hysteria2\n    server: example.com\n    port: 443\n    auth-str: legacy-secret\n    obfs: none\n    up: 50\n    down: 0\n";
        let cfg = Config::parse(ok_auth_str).unwrap();
        assert_eq!(cfg.proxies[0].up.as_deref(), Some("50"));
        assert_eq!(cfg.proxies[0].down.as_deref(), Some("0"));

        for bad in [
            "proxies:\n  - {name: h, type: hysteria2, server: a.com, port: 443, auth-str: pw, obfs: salamander}\n",
            "proxies:\n  - {name: h, type: hysteria2, server: a.com, port: 443, auth-str: pw, obfs: gecko, obfs-password: x}\n",
            "proxies:\n  - {name: h, type: hysteria2, server: a.com, port: 443, auth-str: pw, ports: 6000-5000}\n",
            "proxies:\n  - {name: h, type: hysteria2, server: a.com, port: 443, auth-str: pw, hop-interval: 1s}\n",
            "proxies:\n  - {name: h, type: hysteria2, server: a.com, port: 443, auth-str: pw, up: -5}\n",
            "proxies:\n  - {name: h, type: hysteria2, server: a.com, port: 443, auth-str: pw, client-fingerprint: invalid}\n",
            "proxies:\n  - {name: h, type: hysteria2, server: a.com, port: 443, auth-str: pw, fingerprint: bad}\n",
            "proxies:\n  - {name: h, type: hysteria2, server: a.com, port: 443, auth-str: pw, ech-opts: {enable: true, config: '!!!'}}\n",
        ] {
            assert!(Config::parse(bad.as_bytes()).is_err(), "should fail: {bad}");
        }
    }

    #[test]
    fn accepts_quic_sniffer_grpc_fields_and_extended_dns_schema() {
        let yaml = br#"
sniffer:
  enable: true
  sniff:
    HTTP: {ports: [80]}
    TLS: {ports: [443]}
    QUIC: {ports: [443]}
dns:
  enable: true
  nameserver:
    - quic://dns.adguard.com:853
    - h3://dns.google/dns-query
  fallback:
    - quic://1.1.1.1:853
  fallback-filter:
    geoip: true
    geoip-code: CN
    geosite: [gfw]
    ipcidr: [240.0.0.0/4]
    domain: [+.google.com]
  direct-nameserver:
    - 223.5.5.5
  respect-rules: true
  fake-ip-filter-mode: whitelist
  prefer-h3: true
  use-system-hosts: true
  ecs: 1.2.3.0/24
  ecs-override: true
proxies:
  - name: g
    type: vless
    server: example.com
    port: 443
    uuid: 11111111-1111-4111-8111-111111111111
    network: grpc
    grpc-opts:
      grpc-service-name: gun
      multi-mode: true
      authority: grpc.example.com
"#;
        let cfg = Config::parse(yaml).unwrap();
        assert!(cfg.sniffer.sniff.contains_key("QUIC"));
        assert_eq!(cfg.dns.fallback, ["quic://1.1.1.1:853"]);
        assert!(cfg.dns.fallback_filter.geoip);
        assert_eq!(cfg.dns.fallback_filter.geoip_code, "CN");
        assert_eq!(cfg.dns.fallback_filter.geosite, ["gfw"]);
        assert_eq!(cfg.dns.fallback_filter.ipcidr, ["240.0.0.0/4"]);
        assert_eq!(cfg.dns.fallback_filter.domain, ["+.google.com"]);
        assert_eq!(cfg.dns.direct_nameserver, ["223.5.5.5"]);
        assert!(cfg.dns.respect_rules);
        assert_eq!(cfg.dns.fake_ip_filter_mode, FakeIpFilterMode::Whitelist);
        assert!(cfg.dns.prefer_h3);
        assert!(cfg.dns.use_system_hosts);
        assert_eq!(cfg.dns.ecs.as_deref(), Some("1.2.3.0/24"));
        assert!(cfg.dns.ecs_override);
        assert!(cfg.proxies[0].grpc_opts.multi_mode);
        assert_eq!(
            cfg.proxies[0].grpc_opts.authority.as_deref(),
            Some("grpc.example.com")
        );

        // Invalid ECS / fallback scheme / fallback-filter CIDR are rejected.
        assert!(Config::parse(b"dns:\n  ecs: not-a-cidr\n").is_err());
        assert!(Config::parse(b"dns:\n  ecs: 1.2.3.4\n").is_err());
        assert!(Config::parse(b"dns:\n  ecs: 2001:db8::/48\n").is_ok());
        assert!(Config::parse(b"dns:\n  fallback: [ftp://1.1.1.1]\n").is_err());
        assert!(Config::parse(b"dns:\n  direct-nameserver: [ftp://1.1.1.1]\n").is_err());
        assert!(Config::parse(b"dns:\n  fallback-filter:\n    ipcidr: [bad]\n").is_err());
    }
}

#[cfg(test)]
mod tailscale_tests {
    use super::*;

    #[test]
    fn parses_mihomo_tailscale_proxies() {
        let config = Config::parse(
            b"proxies:\n  - {name: ts, type: tailscale, auth-key: tskey-auth-x, hostname: clyntis-mac, exit-node: us-exit, accept-routes: true, ephemeral: true}\n  - {name: node, type: vless, server: example.com, port: 443, uuid: 11111111-1111-4111-8111-111111111111}\n  - {name: ts2, type: tailscale, dialer-proxy: node, control-url: 'https://headscale.example'}\nrules: ['IP-CIDR,100.64.0.0/10,ts,no-resolve', 'DOMAIN-SUFFIX,ts.net,ts', 'MATCH,DIRECT']\n",
        )
        .unwrap();
        let ts = &config.proxies[0];
        assert_eq!(ts.kind, ProxyKind::Tailscale);
        assert_eq!(ts.tailscale.auth_key.as_deref(), Some("tskey-auth-x"));
        assert_eq!(ts.tailscale.exit_node.as_deref(), Some("us-exit"));
        assert!(ts.tailscale.ephemeral);
        assert_eq!(config.proxies[2].dialer_proxy.as_deref(), Some("node"));
        // Unknown keys are still rejected, and tailscale keys need the type.
        assert!(Config::parse(b"proxies:\n  - {name: ts, type: tailscale, bogus: 1}\n").is_err());
        assert!(Config::parse(b"proxies:\n  - {name: v, type: vless, server: a.b, port: 1, uuid: 11111111-1111-4111-8111-111111111111, auth-key: x}\n").is_err());
        assert!(Config::parse(b"proxies:\n  - {name: v, type: vless, uuid: 11111111-1111-4111-8111-111111111111}\n").is_err());
        assert!(
            Config::parse(b"proxies:\n  - {name: ts, type: tailscale, dialer-proxy: missing}\n")
                .is_err()
        );
        assert!(
            Config::parse(b"proxies:\n  - {name: ts, type: tailscale, dialer-proxy: ts}\n")
                .is_err()
        );
        for dir in ["/etc/x", "../x", "a/../../x", "~/x", "C:\\\\x"] {
            let yaml = format!("proxies:\n  - {{name: ts, type: tailscale, state-dir: '{dir}'}}\n");
            assert!(Config::parse(yaml.as_bytes()).is_err(), "{dir}");
        }
        assert!(
            Config::parse(b"proxies:\n  - {name: ts, type: tailscale, state-dir: nodes/home}\n")
                .is_ok()
        );
        assert!(
            Config::parse(
                b"proxies:\n  - {name: ts, type: tailscale, control-url: 'http://headscale.example'}\n"
            )
            .is_ok()
        );
        assert!(
            Config::parse(
                b"proxies:\n  - {name: ts, type: tailscale, control-url: 'ftp://headscale.example'}\n"
            )
            .is_err()
        );
        // The auth key never leaves through serialization.
        assert!(!serde_json::to_string(&config).unwrap().contains("tskey"));
    }

    #[test]
    fn serve_forwards_only_to_this_device_outside_outbound_ports() {
        let parse = |serve: &str| {
            Config::parse(
                format!("proxies:\n  - {{name: ts, type: tailscale, serve: {serve}}}\n").as_bytes(),
            )
        };
        let config = parse("[{port: 47821, to: '127.0.0.1:47821', allow: [iphone, 100.101.102.103]}, {port: 22, to: '[::1]:22'}]").unwrap();
        let serve = config.proxies[0].tailscale.serve.as_ref().unwrap();
        assert_eq!(serve[0].port, 47821);
        assert_eq!(serve[0].to, "127.0.0.1:47821".parse().unwrap());
        assert_eq!(
            serve[0].allow.as_deref(),
            Some(&["iphone".to_owned(), "100.101.102.103".to_owned()][..])
        );
        assert_eq!(serve[1].allow, None);
        for bad in [
            // Not this device: the node must not become a relay.
            "[{port: 47821, to: '192.0.2.10:47821'}]",
            "[{port: 47821, to: '8.8.8.8:53'}]",
            // The node's own outbound ports.
            "[{port: 49152, to: '127.0.0.1:1'}]",
            "[{port: 65000, to: '127.0.0.1:1'}]",
            "[{port: 0, to: '127.0.0.1:1'}]",
            "[{port: 22, to: '127.0.0.1:0'}]",
            // Listed twice.
            "[{port: 22, to: '127.0.0.1:22'}, {port: 22, to: '127.0.0.1:2222'}]",
            "[{port: 22, to: '127.0.0.1:22', allow: ['']}]",
            "[{port: 22, to: '127.0.0.1:22', bogus: 1}]",
        ] {
            assert!(parse(bad).is_err(), "{bad}");
        }
        assert!(parse("[{port: 65001, to: '127.0.0.1:1'}]").is_ok());
    }

    #[test]
    fn tun_stack_defaults_to_mixed_and_accepts_all_supported_stacks() {
        let default_cfg = Config::default();
        assert_eq!(default_cfg.tun.stack, "mixed");
        for stack in ["mixed", "system", "gvisor", "mips"] {
            let yaml = format!("tun: {{enable: true, stack: {stack}}}\n");
            let parsed = Config::parse(yaml.as_bytes()).unwrap();
            assert_eq!(parsed.tun.stack, stack);
        }
        assert!(Config::parse(b"tun: {enable: true, stack: unknown}\n").is_err());
    }

    #[test]
    fn vless_reality_accepts_raw_udp443_tolerant_base64_mldsa65_and_spider_x() {
        use base64::Engine;
        let pqv = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([7u8; 1952]);
        let pbk_padded = base64::engine::general_purpose::STANDARD.encode([9u8; 32]);
        let yaml = format!(
            "proxies:\n  - name: r1\n    type: vless\n    server: 1.2.3.4\n    port: 443\n    uuid: 11111111-1111-4111-8111-111111111111\n    network: raw\n    tls: true\n    flow: xtls-rprx-vision-udp443\n    reality-opts:\n      public-key: '{pbk_padded}'\n      short-id: '0102'\n      mldsa65-verify: '{pqv}'\n      spider-x: /login\n"
        );
        let cfg = Config::parse(yaml.as_bytes()).unwrap();
        let p = &cfg.proxies[0];
        assert_eq!(p.network, "raw");
        assert_eq!(p.flow, "xtls-rprx-vision-udp443");
        let r = p.reality_opts.as_ref().unwrap();
        assert_eq!(r.mldsa65_verify.as_deref(), Some(pqv.as_str()));
        assert_eq!(r.spider_x.as_deref(), Some("/login"));

        let bad_pqv = yaml.replace(&pqv, "AQID");
        assert!(Config::parse(bad_pqv.as_bytes()).is_err());
        let bad_spx = yaml.replace("/login", "login");
        assert!(Config::parse(bad_spx.as_bytes()).is_err());
    }

    #[test]
    fn vless_vision_allows_mlkem768x25519plus_without_tls_and_rejects_none() {
        use base64::Engine;
        let key32 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([0x42u8; 32]);
        let enc = format!("mlkem768x25519plus.native.0rtt.{key32}");
        for flow in ["xtls-rprx-vision", "xtls-rprx-vision-udp443"] {
            let yaml = format!(
                "proxies:\n  - name: v1\n    type: vless\n    server: 1.2.3.4\n    port: 443\n    uuid: 11111111-1111-4111-8111-111111111111\n    network: tcp\n    tls: false\n    flow: {flow}\n    encryption: '{enc}'\n"
            );
            let cfg = Config::parse(yaml.as_bytes()).unwrap_or_else(|e| {
                panic!("Vision+encryption without TLS must pass for {flow}: {e}")
            });
            assert_eq!(cfg.proxies[0].flow, flow);
            assert!(!cfg.proxies[0].tls);
            assert_eq!(cfg.proxies[0].encryption.as_deref(), Some(enc.as_str()));

            let none_yaml = yaml.replace(&enc, "none");
            assert!(
                Config::parse(none_yaml.as_bytes()).is_err(),
                "Vision with encryption: none and tls: false must be rejected"
            );
            let omitted_yaml = yaml.replace(&format!("    encryption: '{enc}'\n"), "");
            assert!(
                Config::parse(omitted_yaml.as_bytes()).is_err(),
                "Vision without encryption and tls: false must be rejected"
            );
        }
    }

    #[test]
    fn hysteria2_allows_omitted_port_with_ports_and_validates_quic_tuning() {
        let yaml = br#"
proxies:
  - name: hy2-hop
    type: hysteria2
    server: hy.example.com
    ports: 20000-20002
    password: secret
    cwnd: 64
    udp-mtu: 1200
    initial-stream-receive-window: 8388608
    max-stream-receive-window: 8388608
    initial-connection-receive-window: 20971520
    max-connection-receive-window: 20971520
  - name: hy2-aliases
    type: hysteria2
    server: hy2.example.com
    port: 0
    ports: "443,5000-5001"
    password: secret
    udpMtu: 65535
    initStreamReceiveWindow: 1024
    maxStreamReceiveWindow: 2048
    initConnReceiveWindow: 4096
    maxConnReceiveWindow: 8192
"#;
        let cfg = Config::parse(yaml).unwrap();
        let p0 = &cfg.proxies[0];
        assert_eq!(p0.port, 0);
        assert_eq!(p0.effective_port(), 20000);
        assert_eq!(port_list(p0).unwrap(), vec![20000, 20001, 20002]);
        assert_eq!(p0.cwnd, Some(64));
        assert_eq!(p0.udp_mtu, Some(1200));
        assert_eq!(p0.initial_stream_receive_window, Some(8_388_608));
        assert_eq!(p0.max_stream_receive_window, Some(8_388_608));
        assert_eq!(p0.initial_connection_receive_window, Some(20_971_520));
        assert_eq!(p0.max_connection_receive_window, Some(20_971_520));

        let p1 = &cfg.proxies[1];
        assert_eq!(p1.effective_port(), 443);
        assert_eq!(port_list(p1).unwrap(), vec![443, 5000, 5001]);
        assert_eq!(p1.udp_mtu, Some(65535));
        assert_eq!(p1.initial_stream_receive_window, Some(1024));
        assert_eq!(p1.max_stream_receive_window, Some(2048));
        assert_eq!(p1.initial_connection_receive_window, Some(4096));
        assert_eq!(p1.max_connection_receive_window, Some(8192));

        // Additional kebab/camel aliases
        let alias_yaml = br#"
proxies:
  - name: hy2-kebab-short
    type: hysteria2
    server: hy.example.com
    port: 443
    password: secret
    init-stream-receive-window: 100
    init-conn-receive-window: 200
    max-conn-receive-window: 400
    disable-loss-compensation: true
    congestion: force-brutal
"#;
        let alias_cfg = Config::parse(alias_yaml).unwrap();
        assert!(alias_cfg.proxies[0].disable_loss_compensation);
        assert_eq!(
            alias_cfg.proxies[0].congestion.as_deref(),
            Some("force-brutal")
        );

        let bbr_yaml = br#"
proxies:
  - name: hy2-bbr
    type: hysteria2
    server: hy.example.com
    port: 443
    password: secret
    brutalDisableLossCompensation: true
    congestion: BBR
"#;
        let bbr = Config::parse(bbr_yaml).unwrap();
        assert!(bbr.proxies[0].disable_loss_compensation);
        assert_eq!(bbr.proxies[0].congestion.as_deref(), Some("BBR"));

        assert!(Config::parse(b"proxies:\n  - {name: h, type: hysteria2, server: a.com, port: 443, password: pw, congestion: reno}\n").is_err());
        assert!(Config::parse(b"proxies:\n  - {name: v, type: vless, server: a.com, port: 443, uuid: 11111111-2222-3333-4444-555555555555, congestion: bbr}\n").is_err());
        assert!(Config::parse(b"proxies:\n  - {name: v, type: vless, server: a.com, port: 443, uuid: 11111111-2222-3333-4444-555555555555, disable-loss-compensation: true}\n").is_err());
        assert_eq!(
            alias_cfg.proxies[0].initial_stream_receive_window,
            Some(100)
        );
        assert_eq!(
            alias_cfg.proxies[0].initial_connection_receive_window,
            Some(200)
        );
        assert_eq!(
            alias_cfg.proxies[0].max_connection_receive_window,
            Some(400)
        );
        // Unset tuning fields are skipped on serialization.
        let serialized = serde_json::to_value(&alias_cfg.proxies[0]).unwrap();
        assert!(serialized.get("cwnd").is_none());
        assert!(serialized.get("udp-mtu").is_none());

        for bad in [
            // Missing both port and ports
            "proxies:\n  - {name: h, type: hysteria2, server: a.com, password: pw}\n",
            // Empty ports with omitted port
            "proxies:\n  - {name: h, type: hysteria2, server: a.com, ports: '   ', password: pw}\n",
            // VLESS cannot omit port even with ports
            "proxies:\n  - {name: v, type: vless, server: a.com, ports: '443', uuid: 11111111-1111-4111-8111-111111111111}\n",
            // Invalid QUIC bounds
            "proxies:\n  - {name: h, type: hysteria2, server: a.com, port: 443, password: pw, cwnd: 0}\n",
            "proxies:\n  - {name: h, type: hysteria2, server: a.com, port: 443, password: pw, udp-mtu: 0}\n",
            "proxies:\n  - {name: h, type: hysteria2, server: a.com, port: 443, password: pw, udp-mtu: 1199}\n",
            "proxies:\n  - {name: h, type: hysteria2, server: a.com, port: 443, password: pw, initial-stream-receive-window: 0}\n",
            "proxies:\n  - {name: h, type: hysteria2, server: a.com, port: 443, password: pw, max-stream-receive-window: 0}\n",
            "proxies:\n  - {name: h, type: hysteria2, server: a.com, port: 443, password: pw, initial-connection-receive-window: 0}\n",
            "proxies:\n  - {name: h, type: hysteria2, server: a.com, port: 443, password: pw, max-connection-receive-window: 0}\n",
            "proxies:\n  - {name: h, type: hysteria2, server: a.com, port: 443, password: pw, initial-stream-receive-window: 200, max-stream-receive-window: 100}\n",
            "proxies:\n  - {name: h, type: hysteria2, server: a.com, port: 443, password: pw, initial-connection-receive-window: 200, max-connection-receive-window: 100}\n",
        ] {
            assert!(Config::parse(bad.as_bytes()).is_err(), "should fail: {bad}");
        }
    }

    #[test]
    fn grpc_idle_timeout_and_permit_without_stream_options() {
        let yaml = br#"
proxies:
  - name: g1
    type: vless
    server: example.com
    port: 443
    uuid: 11111111-1111-4111-8111-111111111111
    network: grpc
    grpc-opts:
      grpc-service-name: gun
      idle-timeout: 15
      permit-without-stream: true
  - name: g2
    type: vless
    server: example.com
    port: 443
    uuid: 11111111-1111-4111-8111-111111111111
    network: grpc
    grpc-opts:
      idleTimeout: 30
      permitWithoutStream: true
  - name: g3
    type: vless
    server: example.com
    port: 443
    uuid: 11111111-1111-4111-8111-111111111111
    network: grpc
"#;
        let cfg = Config::parse(yaml).unwrap();
        assert_eq!(cfg.proxies[0].grpc_opts.idle_timeout, Some(15));
        assert!(cfg.proxies[0].grpc_opts.permit_without_stream);
        assert_eq!(cfg.proxies[1].grpc_opts.idle_timeout, Some(30));
        assert!(cfg.proxies[1].grpc_opts.permit_without_stream);
        assert_eq!(cfg.proxies[2].grpc_opts.idle_timeout, None);
        assert!(!cfg.proxies[2].grpc_opts.permit_without_stream);
        assert!(
            serde_json::to_value(&cfg.proxies[2].grpc_opts)
                .unwrap()
                .get("idle-timeout")
                .is_none()
        );
        assert!(
            serde_json::to_value(&cfg.proxies[2].grpc_opts)
                .unwrap()
                .get("grpc-user-agent")
                .is_none()
        );

        // Non-gRPC proxy setting grpc-opts idle-timeout or permit-without-stream must fail.
        for bad in [
            "proxies:\n  - {name: v, type: vless, server: a.com, port: 443, uuid: 11111111-1111-4111-8111-111111111111, grpc-opts: {idle-timeout: 10}}\n",
            "proxies:\n  - {name: v, type: vless, server: a.com, port: 443, uuid: 11111111-1111-4111-8111-111111111111, grpc-opts: {permit-without-stream: true}}\n",
        ] {
            assert!(Config::parse(bad.as_bytes()).is_err(), "should fail: {bad}");
        }
    }

    #[test]
    fn rejects_unusable_tiny_fake_ip_ranges() {
        assert!(Config::parse(b"dns: {fake-ip-range: 198.18.0.0/30}\n").is_ok());
        assert!(Config::parse(b"dns: {fake-ip-range6: 'fdfe:dcba:9876::/126'}\n").is_ok());
        for bad in [
            "dns: {fake-ip-range: 198.18.0.0/31}\n",
            "dns: {fake-ip-range: 198.18.0.1/32}\n",
            "dns: {fake-ip-range6: 'fdfe:dcba:9876::/127'}\n",
            "dns: {fake-ip-range6: 'fdfe:dcba:9876::1/128'}\n",
        ] {
            assert!(Config::parse(bad.as_bytes()).is_err(), "should fail: {bad}");
        }
    }

    #[test]
    fn tailscale_control_url_allows_http_and_https_and_rejects_invalid() {
        for ok in [
            "https://headscale.example",
            "http://headscale.example",
            "http://192.168.1.10:8080",
            "http://192.168.1.10:8080/control",
            "http://[::1]:8080",
            "https://[::1]/hs",
        ] {
            let yaml =
                format!("proxies:\n  - {{name: ts, type: tailscale, control-url: '{ok}'}}\n");
            assert!(Config::parse(yaml.as_bytes()).is_ok(), "should pass: {ok}");
        }
        for bad in [
            "ftp://headscale.example",
            "headscale.example",
            "http://",
            "https://",
            "http:///path",
            "http://:8080",
            "http://[]",
            "http://[::1",
            "http://headscale.example:0",
            "http://headscale.example:notaport",
            "http://bad host.example",
        ] {
            let yaml =
                format!("proxies:\n  - {{name: ts, type: tailscale, control-url: '{bad}'}}\n");
            assert!(
                Config::parse(yaml.as_bytes()).is_err(),
                "should fail: {bad}"
            );
        }
    }
}
