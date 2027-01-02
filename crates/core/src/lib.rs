//! Embeddable proxy core. Runtime and OS policy belong to the host.
mod adblock;
mod api;
pub mod cos;
pub mod dns;
mod inbound;
mod jq;
mod memory;
mod mitm;
mod observe;
pub mod requests;
mod rewrite;
mod script;
pub use mitm::{check_authority, describe_authority, generate_authority};
/// The host [`check_authority`] issues its certificate for.
pub fn mitm_check_host() -> &'static str {
    mitm::CHECK_HOST
}
mod icmp;
mod ntp;
mod packet;
mod profile;
mod resources;
mod tcp_nat;
pub use resources::Freshness;
mod dns_leak;
pub use dns_leak::{DnsLeakAudit, DnsLeakTest};
mod route_test;
pub use route_test::{RouteTest, parse_test_target};
mod sniff;
mod tailscale;
#[cfg(test)]
mod tests;
mod traffic;
pub use traffic::{ConnectionTraffic, HostTraffic, TrafficDetails};

use anyhow::{Context, Result, bail, ensure};
use async_trait::async_trait;
use clyntis_config::{
    Config, GroupKind, Mode, ProxyKind,
    rule::{HostMatchCtx, Rule},
};
use clyntis_platform::Hooks;
use clyntis_protocol::{BoxStream, Datagram, Target};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, VecDeque},
    net::SocketAddr,
    sync::{
        Arc, Mutex, RwLock,
        atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::{io::AsyncWriteExt, task::JoinSet};
use tokio_util::sync::CancellationToken;

/// Fake-IP names kept by the iOS tunnel; apps query again within seconds
/// (answers have a one-second TTL), so evicted names come back at once.
const HOSTED_FAKE_CAPACITY: usize = 8192;
/// How long an idle cached Hysteria2 client with 0 active streams is kept.
const HYSTERIA2_IDLE_TIMEOUT: Duration = Duration::from_secs(5 * 60);
/// How long without dials before UrlTest background probing pauses.
const URL_TEST_IDLE_TIMEOUT: Duration = Duration::from_secs(30 * 60);
/// Maximum entries in the policy-epoch-guarded route decision LRU cache.
const ROUTE_CACHE_CAPACITY: usize = 128;
/// Maximum hops allowed in a `dialer-proxy` chain before failing as cyclic/too deep.
const MAX_DIALER_PROXY_DEPTH: usize = 8;

fn sniffer_domain_match(pattern: &str, host: &str) -> bool {
    clyntis_config::rule::domain_pattern(pattern)
        .is_ok_and(|m| m.evaluate(&host.to_ascii_lowercase(), None, 0, "", false) == Some(true))
}

struct CachedHysteria2 {
    client: Arc<clyntis_protocol::hysteria2::Client>,
    epoch: u64,
    last_used: Instant,
    active: Arc<AtomicUsize>,
}
type Hysteria2Slot = Arc<tokio::sync::Mutex<Option<CachedHysteria2>>>;
/// How often the info log summarizes ad blocks.
const ADBLOCK_SUMMARY_EVERY: Duration = Duration::from_secs(60);
/// Retrying resources that were missing at start: first wait, then doubling.
const MISSING_RETRY_FIRST: Duration = Duration::from_secs(5);
const MISSING_RETRY_MAX: Duration = Duration::from_secs(10 * 60);
type XudpSlot = Arc<tokio::sync::Mutex<clyntis_protocol::xudp::MuxPool>>;
type DialProxyFuture<'a> = std::pin::Pin<
    Box<
        dyn std::future::Future<Output = Result<(BoxStream, Option<std::net::IpAddr>)>> + Send + 'a,
    >,
>;

pub struct Core {
    pub config: Config,
    pub resolver: Arc<dns::Resolver>,
    hooks: Hooks,
    policy: RwLock<Policy>,
    pub stop: CancellationToken,
    traffic: Mutex<traffic::Ledger>,
    pub upload: AtomicU64,
    pub download: AtomicU64,
    packet_phase: AtomicU32,
    packet_turns: AtomicU64,
    pub(crate) tun_tcp_mode: AtomicU32,
    pub tun_native_tcp_accepted: AtomicU64,
    pub tun_smoltcp_tcp_accepted: AtomicU64,
    pub tun_smoltcp_initialized: std::sync::atomic::AtomicBool,
    slots: Arc<tokio::sync::Semaphore>,
    lifecycle: Mutex<bool>,
    pub events: tokio::sync::broadcast::Sender<String>,
    resources: RwLock<Arc<resources::Resources>>,
    resource_loading: tokio::sync::Mutex<()>,
    resource_notify: tokio::sync::Notify,
    /// The user's ad blocking allowlist: the configuration's until the apps
    /// replace it while running, and kept across resource refreshes.
    adblock_allow: RwLock<Vec<String>>,
    /// What the saved profile last held: the selection and the fake-IP
    /// generation, so an unchanged profile is not exported and written again.
    saved_profile: Mutex<Option<(HashMap<String, String>, u64)>>,
    clock: Arc<clyntis_protocol::tls::Clock>,
    xudp_pool: std::sync::Mutex<HashMap<String, XudpSlot>>,
    /// One authenticated QUIC connection per Hysteria2 proxy, shared by all
    /// its TCP and UDP traffic; each slot serializes reconnects.
    hysteria2: Mutex<HashMap<String, Hysteria2Slot>>,
    xudp_key: [u8; 32],
    tailscale: Mutex<HashMap<String, clyntis_tailscale::Node>>,
    /// Bumped on every network change so url-test groups re-test at once.
    network_epoch: tokio::sync::watch::Sender<u64>,
    /// The device network as the host last reported it, and the index of the
    /// network-overrides entry applied for it.
    network: RwLock<(clyntis_config::network::NetworkInfo, Option<usize>)>,
    /// Local device addresses seen on the most recent `network_changed` (or
    /// initial `set_network`) so flows already bound to newly added addresses
    /// survive debounced reconnects.
    last_reconnected_ips: Mutex<Option<Vec<std::net::IpAddr>>>,
    /// Recent connections and decrypted HTTP requests.
    pub requests: Arc<requests::Requests>,
    /// HTTPS decryption: the settings, the CA and the per-host certificates.
    mitm: mitm::Interceptor,
    /// Scripts of rewrite modules: the store and the runs at once.
    scripts: script::Engine,
    rewrite_stats: rewrite::Stats,
    /// Monotonic epoch bumped whenever routing policy, selection, or network rules change.
    policy_epoch: AtomicU64,
    /// Small LRU cache of rule-mode route decisions guarded by `policy_epoch`.
    route_cache: Mutex<RouteCache>,
    /// Epoch-anchored monotonic clock and last dial timestamp (ms) for UrlTest idle_timeout.
    started_at: Instant,
    last_dial_ms: AtomicU64,
    url_test_wake: tokio::sync::Notify,
}
struct Policy {
    mode: Mode,
    rules: Arc<[Rule]>,
    raw_rules: Arc<[String]>,
    selection: HashMap<String, String>,
    delay: HashMap<String, u64>,
    /// The last probe of each proxy: delay or error, and when (Unix seconds).
    probes: HashMap<String, (Option<u64>, Option<String>, u64)>,
}
/// A connection refused by its route (REJECT); carries the decision so the
/// caller can log it like any other connection.
#[derive(Debug)]
pub(crate) struct Rejected(pub(crate) RouteDecision);
impl std::fmt::Display for Rejected {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("connection rejected")
    }
}
impl std::error::Error for Rejected {}

#[derive(Debug)]
pub(crate) struct Cancelled;
impl std::fmt::Display for Cancelled {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("connection cancelled")
    }
}
impl std::error::Error for Cancelled {}

pub(crate) trait PeerReset {
    /// Hints that closing this inbound peer stream after cancellation
    /// should send TCP RST instead of FIN so streaming clients treat it
    /// as a network reset rather than a clean EOF.
    fn reset_peer(&mut self) {}
}
impl PeerReset for BoxStream {}
impl PeerReset for tokio::io::DuplexStream {}
impl<S: tokio::io::AsyncRead + PeerReset> PeerReset for tokio::io::BufReader<S> {
    fn reset_peer(&mut self) {
        self.get_mut().reset_peer();
    }
}
impl PeerReset for tokio::net::TcpStream {
    fn reset_peer(&mut self) {
        let _ = socket2::SockRef::from(&*self).set_linger(Some(Duration::ZERO));
    }
}

/// Where a relayed connection goes and why: the node, the rule that chose it
/// and the client that opened it, for the connection list and request log.
#[derive(Clone, Debug, Default)]
pub struct Routed {
    pub node: String,
    pub rule: String,
    pub source: String,
    pub(crate) local_ip: Option<std::net::IpAddr>,
}
impl Routed {
    pub(crate) fn new(decision: &RouteDecision, source: &str) -> Self {
        Self {
            node: decision.node.clone(),
            rule: decision.rule.clone(),
            source: source.to_owned(),
            local_ip: None,
        }
    }

    pub(crate) fn with_local_ip(mut self, local_ip: Option<std::net::IpAddr>) -> Self {
        self.local_ip = local_ip;
        self
    }
}
impl From<String> for Routed {
    fn from(node: String) -> Self {
        Self {
            node,
            ..Self::default()
        }
    }
}
impl From<&str> for Routed {
    fn from(node: &str) -> Self {
        node.to_owned().into()
    }
}

#[derive(Clone, Debug)]
pub(crate) struct RouteDecision {
    pub(crate) node: String,
    pub(crate) group: String,
    pub(crate) rule: String,
}

#[derive(Clone, Debug)]
pub(crate) struct UdpRoute {
    pub(crate) decision: RouteDecision,
    pub(crate) route_target: Target,
    pub(crate) destination: Target,
}

/// A route decision with what led to it: the address IP rules saw and the
/// index of the matching rule.
#[derive(Clone)]
pub(crate) struct Trace {
    pub(crate) decision: RouteDecision,
    pub(crate) ip: Option<std::net::IpAddr>,
    pub(crate) index: Option<usize>,
    /// Whether a rule made the core resolve the name itself.
    pub(crate) looked_up: bool,
}
impl Trace {
    fn new(
        node: impl Into<String>,
        group: impl Into<String>,
        rule: impl Into<String>,
        ip: Option<std::net::IpAddr>,
    ) -> Self {
        Self {
            decision: RouteDecision {
                node: node.into(),
                group: group.into(),
                rule: rule.into(),
            },
            ip,
            index: None,
            looked_up: false,
        }
    }
}

struct RouteCacheEntry {
    host: String,
    port: u16,
    network: String,
    address: Option<std::net::IpAddr>,
    trace: Trace,
}

#[derive(Default)]
struct RouteCache {
    epoch: u64,
    entries: VecDeque<RouteCacheEntry>,
}

impl RouteCache {
    fn get(
        &mut self,
        epoch: u64,
        host: &str,
        port: u16,
        network: &str,
        address: Option<std::net::IpAddr>,
    ) -> Option<Trace> {
        if self.epoch != epoch {
            self.epoch = epoch;
            self.entries.clear();
            return None;
        }
        let pos = self.entries.iter().position(|e| {
            e.port == port && e.address == address && e.network == network && e.host == host
        })?;
        let entry = self.entries.remove(pos)?;
        let trace = entry.trace.clone();
        self.entries.push_front(entry);
        Some(trace)
    }

    fn insert(
        &mut self,
        epoch: u64,
        host: &str,
        port: u16,
        network: &str,
        address: Option<std::net::IpAddr>,
        trace: Trace,
    ) {
        if self.epoch != epoch {
            self.epoch = epoch;
            self.entries.clear();
        }
        if let Some(pos) = self.entries.iter().position(|e| {
            e.port == port && e.address == address && e.network == network && e.host == host
        }) {
            self.entries.remove(pos);
        } else if self.entries.len() >= ROUTE_CACHE_CAPACITY {
            self.entries.pop_back();
        }
        self.entries.push_front(RouteCacheEntry {
            host: host.to_owned(),
            port,
            network: network.to_owned(),
            address,
            trace,
        });
    }
}

#[allow(clippy::large_enum_variant)]
enum LowerHost<'a> {
    Borrowed(&'a str),
    Stack([u8; 256], usize),
    Heap(String),
}

impl<'a> LowerHost<'a> {
    fn new(host: &'a str) -> Self {
        let trimmed = host.trim_end_matches('.');
        if !trimmed.bytes().any(|b| b.is_ascii_uppercase()) {
            return Self::Borrowed(trimmed);
        }
        let bytes = trimmed.as_bytes();
        if bytes.len() <= 256 {
            let mut buf = [0u8; 256];
            for (dst, &src) in buf[..bytes.len()].iter_mut().zip(bytes) {
                *dst = src.to_ascii_lowercase();
            }
            return Self::Stack(buf, bytes.len());
        }
        Self::Heap(trimmed.to_ascii_lowercase())
    }

    fn as_str(&self) -> &str {
        match self {
            Self::Borrowed(s) => s,
            Self::Stack(buf, len) => std::str::from_utf8(&buf[..*len]).unwrap_or(""),
            Self::Heap(s) => s.as_str(),
        }
    }
}

fn interleave_addresses(addresses: Vec<SocketAddr>) -> Vec<SocketAddr> {
    let primary_v6 = addresses.first().is_some_and(SocketAddr::is_ipv6);
    let mut primary = addresses
        .iter()
        .copied()
        .filter(|addr| addr.is_ipv6() == primary_v6);
    let mut secondary = addresses
        .iter()
        .copied()
        .filter(|addr| addr.is_ipv6() != primary_v6);
    let mut out = Vec::with_capacity(addresses.len());
    loop {
        match (primary.next(), secondary.next()) {
            (Some(a), Some(b)) => {
                out.push(a);
                out.push(b);
            }
            (Some(a), None) => {
                out.push(a);
                out.extend(primary);
                break;
            }
            (None, Some(b)) => {
                out.push(b);
                out.extend(secondary);
                break;
            }
            (None, None) => break,
        }
    }
    out
}

struct ActiveGuard(Arc<AtomicUsize>);
impl Drop for ActiveGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

struct TrackedStream {
    inner: BoxStream,
    _guard: ActiveGuard,
}
impl tokio::io::AsyncRead for TrackedStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}
impl tokio::io::AsyncWrite for TrackedStream {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

struct TrackedDatagram<D> {
    inner: D,
    _guard: ActiveGuard,
}
#[async_trait]
impl<D: Datagram + 'static> Datagram for TrackedDatagram<D> {
    async fn send(&self, target: &Target, bytes: &[u8]) -> Result<()> {
        self.inner.send(target, bytes).await
    }
    async fn recv(&self) -> Result<(Target, Vec<u8>)> {
        self.inner.recv().await
    }
}

/// The member a url-test group should use after a round of probes
/// (`results`: member and delay, `None` when it failed). The current member
/// is kept while it works and no other is faster by more than `tolerance`;
/// once it fails this round, the fastest working member takes over. `None`
/// when nothing worked: the group keeps its selection.
fn url_test_choice(
    current: Option<&str>,
    results: &[(String, Option<u64>)],
    tolerance: u64,
) -> Option<String> {
    let (best, best_delay) = results
        .iter()
        .filter_map(|(name, delay)| delay.map(|d| (name, d)))
        .min_by_key(|(_, d)| *d)?;
    let current_delay = current.and_then(|name| {
        results
            .iter()
            .find(|(member, _)| member == name)
            .and_then(|(_, delay)| *delay)
    });
    match current_delay {
        Some(delay) if best_delay.saturating_add(tolerance) >= delay => current.map(str::to_owned),
        _ => Some(best.clone()),
    }
}

fn without_last_rule_field<'a>(raw: &'a str, expected: &str) -> &'a str {
    let mut depth = 0usize;
    for (index, character) in raw.char_indices().rev() {
        match character {
            ')' => depth += 1,
            '(' => depth = depth.saturating_sub(1),
            ',' if depth == 0 && raw[index + 1..].trim().eq_ignore_ascii_case(expected) => {
                return raw[..index].trim_end();
            }
            _ => {}
        }
    }
    raw
}

fn describe_rule(raw: &str, target: &str) -> String {
    let raw = without_last_rule_field(raw, "no-resolve");
    let raw = without_last_rule_field(raw, target);
    let Some((kind, value)) = raw.split_once(',') else {
        return if raw.eq_ignore_ascii_case("MATCH") {
            "Match".into()
        } else {
            raw.into()
        };
    };
    let kind = kind.trim();
    let value = value.trim();
    let name = match kind.to_ascii_uppercase().as_str() {
        "DOMAIN" => "Domain",
        "DOMAIN-SUFFIX" => "DomainSuffix",
        "DOMAIN-KEYWORD" => "DomainKeyword",
        "DOMAIN-REGEX" => "DomainRegex",
        "DOMAIN-WILDCARD" => "DomainWildcard",
        "IP-CIDR" => "IPCIDR",
        "IP-CIDR6" => "IPCIDR6",
        "GEOIP" => "GeoIP",
        "GEOSITE" => "GeoSite",
        "RULE-SET" => "RuleSet",
        "DST-PORT" => "DstPort",
        "NETWORK" => "Network",
        "NETWORK-NAME" => "NetworkName",
        "AND" => "And",
        "OR" => "Or",
        "NOT" => "Not",
        _ => kind,
    };
    format!("{name}({value})")
}

#[cfg(test)]
mod connection_log_tests {
    use super::describe_rule;

    #[test]
    fn clash_style_rule_descriptions_preserve_the_match_condition() {
        assert_eq!(describe_rule("MATCH,DIRECT", "DIRECT"), "Match");
        assert_eq!(
            describe_rule("DOMAIN-SUFFIX,chatgpt.com,OpenAI", "OpenAI"),
            "DomainSuffix(chatgpt.com)"
        );
        assert_eq!(
            describe_rule("GEOIP,CN,DIRECT,no-resolve", "DIRECT"),
            "GeoIP(CN)"
        );
        assert_eq!(
            describe_rule("DOMAIN-SUFFIX, example.com, Proxy Group", "Proxy Group"),
            "DomainSuffix(example.com)"
        );
    }
}
#[derive(Clone, Serialize)]
pub struct Connection {
    pub id: String,
    pub metadata: Target,
    pub network: String,
    pub chains: Vec<String>,
    /// The rule that chose the route, as the log shows it.
    pub rule: String,
    /// The client address, when the inbound knows it.
    pub source: String,
    pub upload: u64,
    pub download: u64,
    pub start: String,
    #[serde(skip)]
    pub cancel: CancellationToken,
}
pub struct Running {
    core: Arc<Core>,
    tasks: JoinSet<()>,
    system_dns_tasks: JoinSet<()>,
    pub addresses: Vec<SocketAddr>,
    pub controller_address: Option<SocketAddr>,
}
impl Running {
    pub async fn rebind_system_dns(&mut self, address: SocketAddr) -> Result<()> {
        let configured: SocketAddr = self.core.config.dns.listen.parse()?;
        let mut tasks = JoinSet::new();
        if configured.port() != address.port()
            || (!configured.ip().is_unspecified() && configured.ip() != address.ip())
        {
            let udp = tokio::net::UdpSocket::bind(address)
                .await
                .with_context(|| format!("cannot rebind system DNS UDP at {address}"))?;
            let tcp = tokio::net::TcpListener::bind(address)
                .await
                .with_context(|| format!("cannot rebind system DNS TCP at {address}"))?;
            let core = self.core.clone();
            tasks.spawn(async move {
                inbound::dns_udp_local(core, udp, address.ip()).await;
            });
            let core = self.core.clone();
            tasks.spawn(async move {
                inbound::dns_tcp_local(core, tcp, address.ip()).await;
            });
        }
        self.system_dns_tasks.abort_all();
        while self.system_dns_tasks.join_next().await.is_some() {}
        self.system_dns_tasks = tasks;
        Ok(())
    }
    pub async fn shutdown(mut self) {
        match tokio::time::timeout(Duration::from_millis(500), self.core.save_profile_async()).await
        {
            Ok(Ok(())) => {}
            Ok(Err(_)) => tracing::warn!("cannot save profile"),
            Err(_) => tracing::warn!("timed out saving profile during shutdown"),
        }
        self.core.stop.cancel();
        // Closes the Hysteria2 connections once their streams are gone.
        self.core.hysteria2.lock().unwrap().clear();
        // The pool is process-wide: a later core must not reuse this one's.
        clyntis_protocol::grpc::reset_pool();
        self.tasks.abort_all();
        self.system_dns_tasks.abort_all();
        let _ = tokio::time::timeout(Duration::from_secs(1), async {
            while self.tasks.join_next().await.is_some() {}
        })
        .await;
        *self.core.lifecycle.lock().unwrap() = false;
    }
}
impl Drop for Running {
    fn drop(&mut self) {
        self.core.stop.cancel();
        self.core.hysteria2.lock().unwrap().clear();
        // The pool is process-wide: a later core must not reuse this one's.
        clyntis_protocol::grpc::reset_pool();
        self.tasks.abort_all();
    }
}
impl Core {
    pub fn new(config: Config, hooks: Hooks) -> Result<Arc<Self>> {
        config.validate()?;
        let mut dns = config.dns.clone();
        dns.ipv6 &= config.ipv6;
        let clock = Arc::new(clyntis_protocol::tls::Clock::default());
        let resolver = Arc::new(dns::Resolver::new_with_clock(
            dns,
            hooks.clone(),
            clock.clone(),
        ));
        resolver.set_hosts(&config.hosts);
        if config.internal_host_packet_io {
            // ~300 bytes per name: 2.4 MiB instead of 9.4 MiB at the default.
            resolver.set_fake_capacity(HOSTED_FAKE_CAPACITY);
        }
        let mut selection = HashMap::new();
        for group in &config.proxy_groups {
            selection.insert(group.name.clone(), group.proxies[0].clone());
        }
        let rules = config
            .rules
            .iter()
            .map(|r| Rule::parse(r))
            .collect::<Result<Vec<_>>>()?;
        let policy = Policy {
            mode: config.mode.clone(),
            raw_rules: Arc::from(config.rules.clone()),
            rules: Arc::from(rules),
            selection,
            delay: HashMap::new(),
            probes: HashMap::new(),
        };
        let (events, _) = tokio::sync::broadcast::channel(256);
        let mut xudp_key = [0; 32];
        xudp_key[..16].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
        xudp_key[16..].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
        let requests = Arc::new(requests::Requests::new(config.internal_host_packet_io));
        let mitm = mitm::Interceptor::new(
            &config.mitm,
            &config.directory,
            config.internal_host_packet_io,
        );
        let scripts = script::Engine::new(&config.directory, config.internal_host_packet_io);
        let traffic = Mutex::new(traffic::Ledger::new(config.internal_host_packet_io));
        let core = Arc::new(Self {
            requests,
            mitm,
            scripts,
            rewrite_stats: rewrite::Stats::default(),
            adblock_allow: RwLock::new(config.adblock.allow.clone()),
            saved_profile: Mutex::new(None),
            config,
            resolver,
            hooks,
            policy: RwLock::new(policy),
            stop: CancellationToken::new(),
            traffic,
            upload: AtomicU64::new(0),
            download: AtomicU64::new(0),
            packet_phase: AtomicU32::new(packet::Phase::Stopped as u32),
            packet_turns: AtomicU64::new(0),
            tun_tcp_mode: AtomicU32::new(0),
            tun_native_tcp_accepted: AtomicU64::new(0),
            tun_smoltcp_tcp_accepted: AtomicU64::new(0),
            tun_smoltcp_initialized: std::sync::atomic::AtomicBool::new(false),
            slots: Arc::new(tokio::sync::Semaphore::new(inbound::CONNECTION_SLOTS)),
            lifecycle: Mutex::new(false),
            events,
            resources: RwLock::new(Arc::new(resources::Resources::default())),
            resource_loading: tokio::sync::Mutex::new(()),
            resource_notify: tokio::sync::Notify::new(),
            clock,
            xudp_pool: Default::default(),
            hysteria2: Default::default(),
            xudp_key,
            tailscale: Default::default(),
            network_epoch: tokio::sync::watch::channel(0).0,
            network: Default::default(),
            last_reconnected_ips: Mutex::new(None),
            policy_epoch: AtomicU64::new(0),
            route_cache: Default::default(),
            started_at: Instant::now(),
            last_dial_ms: AtomicU64::new(0),
            url_test_wake: tokio::sync::Notify::new(),
        });
        if core.config.dns.respect_rules {
            let weak = Arc::downgrade(&core);
            core.resolver.set_route_direct_fn(Arc::new(move |host| {
                weak.upgrade()
                    .and_then(|core| core.classify_domain_direct(host))
            }));
        }
        Ok(core)
    }
    fn classify_domain_direct(&self, host: &str) -> Option<bool> {
        let (mode, rules) = {
            let p = self.policy.read().unwrap();
            (p.mode.clone(), Arc::clone(&p.rules))
        };
        let node_is_direct = |target: &str| -> Option<bool> {
            match self.leaf(target).ok()?.as_str() {
                "DIRECT" => Some(true),
                "REJECT" => None,
                _ => Some(false),
            }
        };
        match mode {
            Mode::Direct => Some(true),
            Mode::Global => node_is_direct("GLOBAL"),
            Mode::Rule => {
                let trimmed = host.trim_end_matches('.');
                if trimmed.is_empty() {
                    return None;
                }
                let lower_host = LowerHost::new(trimmed);
                let host_ctx = HostMatchCtx::new(lower_host.as_str());
                for rule in rules.iter() {
                    match rule
                        .matcher
                        .evaluate_with_ctx(&host_ctx, None, 0, "", !rule.no_resolve)
                    {
                        Some(true) => return node_is_direct(&rule.target),
                        None => return None,
                        Some(false) => {}
                    }
                }
                None
            }
        }
    }
    pub async fn start(self: &Arc<Self>) -> Result<Running> {
        self.start_with_packets(None).await
    }
    pub async fn start_with_packets(
        self: &Arc<Self>,
        packets: Option<Arc<dyn clyntis_platform::PacketIo>>,
    ) -> Result<Running> {
        self.start_with_packets_and_system_dns(packets, None).await
    }
    pub async fn start_with_packets_and_system_dns(
        self: &Arc<Self>,
        packets: Option<Arc<dyn clyntis_platform::PacketIo>>,
        system_dns: Option<SocketAddr>,
    ) -> Result<Running> {
        ensure!(
            self.config.tun.enable == packets.is_some(),
            "tun.enable requires a host PacketIo; disable TUN for listener-only operation"
        );
        {
            let mut started = self.lifecycle.lock().unwrap();
            ensure!(
                !*started && !self.stop.is_cancelled(),
                "core cannot be started twice; create a new core"
            );
            *started = true;
        }
        let result = self.start_inner(packets, system_dns).await;
        if result.is_err() {
            self.stop.cancel();
            *self.lifecycle.lock().unwrap() = false;
        }
        result
    }
    async fn start_inner(
        self: &Arc<Self>,
        packets: Option<Arc<dyn clyntis_platform::PacketIo>>,
        system_dns: Option<SocketAddr>,
    ) -> Result<Running> {
        // Restore the selected node before any background download chooses an
        // outbound. Startup uses local files only and never waits for a server.
        self.load_profile().context("cannot load saved profile")?;
        self.prepare_resources_with(false, resources::LoadMode::Cached)
            .await
            .context("cannot load cached routing resources")?;
        for range in self.config.dns.browser_local_fake_ranges(self.config.ipv6) {
            tracing::warn!(
                %range,
                "fake-IP range is local network space to Chrome: public pages loading names \
                 answered from it are blocked (Local Network Access); set dns.fake-ip-range \
                 or fake-ip-range6 outside it, such as 28.0.0.1/8 and 2001:2::/48"
            );
        }
        *self.tailscale.lock().unwrap() = tailscale::start(self)?;
        let mut tasks = JoinSet::new();
        let mut system_dns_tasks = JoinSet::new();
        let mut addresses = vec![];
        let mut controller_address = None;
        if self.config.ntp.enable {
            let core = self.clone();
            tasks.spawn(async move {
                let mut interval = tokio::time::interval(Duration::from_secs(core.config.ntp.interval.saturating_mul(60)));
                let mut failed = 0u32;
                loop {
                    tokio::select! { _ = core.stop.cancelled() => break, _ = interval.tick() => {} }
                    tokio::select! {
                        _ = core.stop.cancelled() => break,
                        result = core.sync_ntp() => match result {
                            Ok(()) => {
                                if failed >= ntp::WARN_AFTER {
                                    tracing::info!(after_failures = failed, "NTP synchronization recovered");
                                }
                                failed = 0;
                            }
                            Err(error) => {
                                failed += 1;
                                if failed >= ntp::WARN_AFTER {
                                    tracing::warn!(error = %format!("{error:#}"), consecutive = failed, "NTP synchronization failed; retaining current clock offset");
                                } else {
                                    tracing::debug!(error = %format!("{error:#}"), "NTP synchronization failed; retrying at the next interval");
                                }
                            }
                        }
                    }
                }
            });
        }
        if self.config.adblock.enable {
            let core = self.clone();
            tasks.spawn(async move {
                let mut interval = tokio::time::interval(ADBLOCK_SUMMARY_EVERY);
                interval.tick().await;
                loop {
                    tokio::select! {
                        _ = core.stop.cancelled() => break,
                        _ = interval.tick() => {}
                    }
                    if let Some(summary) = core.resolver.adblock_stats.take_summary(5) {
                        tracing::info!("[Adblock] {summary} in the last minute");
                    }
                }
            });
        }
        if self.config.profile.store_fake_ip || self.config.profile.store_selected {
            let core = self.clone();
            let save_every = if self.config.internal_host_packet_io {
                Duration::from_secs(180)
            } else {
                Duration::from_secs(30)
            };
            tasks.spawn(async move {
                let mut interval = tokio::time::interval(save_every);
                loop {
                    tokio::select! {
                        _ = core.stop.cancelled() => break,
                        _ = interval.tick() => {
                            if core.save_profile_async().await.is_err() {
                                tracing::warn!("cannot save profile");
                            }
                        }
                    }
                }
            });
        }
        if let Some(packets) = packets {
            let core = self.clone();
            tasks.spawn(async move {
                // Stops the core however the loop ends, a panic included: a
                // dead packet loop under a live core passed every health
                // check while no packet got through.
                struct StopOnExit(Arc<Core>);
                impl Drop for StopOnExit {
                    fn drop(&mut self) {
                        self.0
                            .packet_phase
                            .store(packet::Phase::Stopped as u32, Ordering::Relaxed);
                        self.0.stop.cancel();
                    }
                }
                let _stop = StopOnExit(core.clone());
                if let Err(error) = packet::run(core.clone(), packets).await {
                    tracing::error!(%error, "packet interface stopped");
                }
            });
        }
        let ip = if self.config.allow_lan {
            if self.config.bind_address == "*" {
                "0.0.0.0".parse()?
            } else {
                self.config.bind_address.parse()?
            }
        } else {
            "127.0.0.1".parse()?
        };
        for (port, kind) in [
            (self.config.port, inbound::Kind::Http),
            (self.config.socks_port, inbound::Kind::Socks),
            (self.config.mixed_port, inbound::Kind::Mixed),
        ] {
            if port == 0 {
                continue;
            }
            let address = SocketAddr::new(ip, port);
            let label = match kind {
                inbound::Kind::Http => "HTTP proxy",
                inbound::Kind::Socks => "SOCKS proxy",
                inbound::Kind::Mixed => "mixed HTTP/SOCKS proxy",
            };
            let listener = tokio::net::TcpListener::bind(address)
                .await
                .with_context(|| format!("cannot bind {label} TCP listener at {address}"))?;
            addresses.push(listener.local_addr()?);
            let core = self.clone();
            tasks.spawn(async move {
                inbound::serve(core, listener, kind).await;
            });
        }
        if self.config.dns.enable {
            let address = &self.config.dns.listen;
            let udp = tokio::net::UdpSocket::bind(address)
                .await
                .with_context(|| format!("cannot bind DNS UDP listener at {address}"))?;
            let tcp = tokio::net::TcpListener::bind(address)
                .await
                .with_context(|| format!("cannot bind DNS TCP listener at {address}"))?;
            let core = self.clone();
            tasks.spawn(async move {
                inbound::dns_udp(core, udp).await;
            });
            let core = self.clone();
            tasks.spawn(async move {
                inbound::dns_tcp(core, tcp).await;
            });
            if let Some(system_dns) = system_dns {
                let configured: SocketAddr = self.config.dns.listen.parse()?;
                if configured.port() != system_dns.port()
                    || (!configured.ip().is_unspecified() && configured.ip() != system_dns.ip())
                {
                    let udp = tokio::net::UdpSocket::bind(system_dns)
                        .await
                        .with_context(|| {
                            format!("cannot bind macOS system DNS UDP listener at {system_dns}")
                        })?;
                    let tcp = tokio::net::TcpListener::bind(system_dns)
                        .await
                        .with_context(|| {
                            format!("cannot bind macOS system DNS TCP listener at {system_dns}")
                        })?;
                    let core = self.clone();
                    system_dns_tasks.spawn(async move {
                        inbound::dns_udp_local(core, udp, system_dns.ip()).await;
                    });
                    let core = self.clone();
                    system_dns_tasks.spawn(async move {
                        inbound::dns_tcp_local(core, tcp, system_dns.ip()).await;
                    });
                }
            }
        }
        if let Some(addr) = &self.config.external_controller {
            let listener = tokio::net::TcpListener::bind(addr)
                .await
                .with_context(|| format!("cannot bind controller TCP listener at {addr}"))?;
            controller_address = Some(listener.local_addr()?);
            let core = self.clone();
            let stop = self.stop.clone();
            tasks.spawn(async move {
                let _ = axum::serve(listener, api::router(core))
                    .with_graceful_shutdown(stop.cancelled_owned())
                    .await;
            });
        }
        for group in self
            .config
            .proxy_groups
            .iter()
            .filter(|g| g.kind == GroupKind::UrlTest)
        {
            let group = group.clone();
            let core = self.clone();
            tasks.spawn(async move {
                let mut interval = tokio::time::interval(Duration::from_secs(group.interval));
                let mut network = core.network_epoch.subscribe();
                loop {
                    let notified = core.url_test_wake.notified();
                    tokio::pin!(notified);
                    notified.as_mut().enable();
                    if core.dial_idle_elapsed() >= URL_TEST_IDLE_TIMEOUT {
                        tokio::select! {
                            _ = core.stop.cancelled() => break,
                            _ = &mut notified => {
                                interval.reset();
                            }
                            changed = network.changed() => {
                                if changed.is_err() { break }
                                network.mark_unchanged();
                                continue;
                            }
                        }
                    } else {
                        tokio::select! {
                            _ = core.stop.cancelled() => break,
                            _ = interval.tick() => {
                                if core.dial_idle_elapsed() >= URL_TEST_IDLE_TIMEOUT {
                                    continue;
                                }
                            }
                            // A new network can change which member works (a LAN
                            // check URL reachable only at home): re-test once it
                            // has settled instead of waiting for the interval.
                            changed = network.changed() => {
                                if changed.is_err() { break }
                                tokio::select! {
                                    _ = core.stop.cancelled() => break,
                                    _ = tokio::time::sleep(Duration::from_secs(2)) => {}
                                }
                                network.mark_unchanged();
                                interval.reset();
                            }
                        }
                    }
                    let results = futures_util::future::join_all(group.proxies.iter().map(|target| {
                        let core = core.clone();
                        let url = group.url.clone();
                        async move {
                            let delay = core.probe(target, &url, Duration::from_secs(5)).await.ok();
                            (target.clone(), delay)
                        }
                    }))
                    .await;
                    let switched = {
                        let mut policy = core.policy.write().unwrap();
                        let current = policy.selection.get(&group.name).cloned();
                        if let Some(next) = url_test_choice(current.as_deref(), &results, group.tolerance) {
                            let changed = current.as_deref() != Some(next.as_str());
                            if changed {
                                tracing::info!(group = %group.name, from = ?current, to = %next, "url-test group switched");
                            }
                            policy.selection.insert(group.name.clone(), next);
                            if changed {
                                core.bump_policy_epoch();
                            }
                            changed
                        } else {
                            false
                        }
                    };
                    if switched {
                        core.traffic.lock().unwrap().cancel_by_chain(&group.name);
                    }
                }
            });
        }
        {
            let core = self.clone();
            tasks.spawn(async move {
                let mut interval = tokio::time::interval(Duration::from_secs(60));
                let mut network = core.network_epoch.subscribe();
                loop {
                    tokio::select! {
                        _ = core.stop.cancelled() => break,
                        _ = interval.tick() => {}
                        changed = network.changed() => {
                            if changed.is_err() { break }
                            network.mark_unchanged();
                        }
                    }
                    core.evict_idle_hysteria2();
                }
            });
        }
        // Recovery and periodic updates share one cancellable worker.
        tasks.spawn(self.clone().maintain_resources());
        Ok(Running {
            system_dns_tasks,
            core: self.clone(),
            tasks,
            addresses,
            controller_address,
        })
    }
    /// Fetch after startup, apply successes independently and retry failures.
    async fn maintain_resources(self: Arc<Self>) {
        let seconds = self
            .config
            .rule_providers
            .values()
            .filter(|p| p.interval > 0)
            .map(|p| p.interval)
            .chain(
                self.config
                    .adblock
                    .enable
                    .then_some(self.config.adblock.interval),
            )
            .chain(
                self.config
                    .rewrite
                    .enable
                    .then_some(self.config.rewrite.interval),
            )
            .chain(std::iter::once(if self.config.geo_auto_update {
                self.config.geo_update_interval.saturating_mul(3600)
            } else {
                86400
            }))
            .min()
            .unwrap_or(86400)
            .max(1);
        let interval = Duration::from_secs(seconds);
        let mut retry = MISSING_RETRY_FIRST;
        // Expired caches are usable immediately, but refresh them shortly after
        // connecting rather than waiting another complete update interval.
        let first_refresh = if self.resource_freshness().ok() == Some(Freshness::Current) {
            interval
        } else {
            MISSING_RETRY_FIRST
        };
        let mut periodic = tokio::time::Instant::now() + first_refresh;
        loop {
            let until_refresh = periodic.saturating_duration_since(tokio::time::Instant::now());
            let delay = if self.resources_incomplete() {
                retry.min(until_refresh)
            } else {
                until_refresh
            };
            tokio::select! {
                _ = self.stop.cancelled() => break,
                _ = tokio::time::sleep(delay) => {}
                _ = self.resource_notify.notified() => {}
            }
            let missing = self.resources_incomplete();
            let refresh = tokio::time::Instant::now() >= periodic;
            tokio::select! {
                _ = self.stop.cancelled() => break,
                result = self.prepare_resources_with(refresh, resources::LoadMode::Available) => {
                    match result {
                        Ok(()) if missing && !self.resources_incomplete() => {
                            tracing::info!("missing routing resources downloaded; applied without reconnecting");
                        }
                        Ok(()) => {}
                        Err(error) => tracing::warn!(error = %format!("{error:#}"), "routing resource refresh failed; retaining previous snapshot"),
                    }
                }
            }
            if refresh {
                periodic = tokio::time::Instant::now() + interval;
            }
            retry = if self.resources_incomplete() {
                (retry * 2).min(MISSING_RETRY_MAX)
            } else {
                MISSING_RETRY_FIRST
            };
        }
    }
    /// Preferred proxy for routing-resource downloads: the
    /// MATCH rule's target, else the first group, else the first proxy. Only a
    /// name that resolves to a real proxy (not DIRECT/REJECT) qualifies. Rules
    /// cannot decide this: they may depend on the resources being fetched.
    pub(crate) fn resource_proxy(&self) -> Option<String> {
        let from_match = self
            .policy
            .read()
            .unwrap()
            .raw_rules
            .iter()
            .rev()
            .find_map(|rule| {
                let mut fields = rule.split(',').map(str::trim);
                if fields.next()?.eq_ignore_ascii_case("MATCH") {
                    fields.next().map(str::to_owned)
                } else {
                    None
                }
            });
        let candidate = from_match
            .filter(|name| name != "DIRECT" && name != "REJECT")
            .or_else(|| self.config.proxy_groups.first().map(|g| g.name.clone()))
            .or_else(|| self.config.proxies.first().map(|p| p.name.clone()))?;
        let leaf = self.leaf(&candidate).ok()?;
        if leaf == "DIRECT" || leaf == "REJECT" {
            return None;
        }
        if self
            .config
            .proxies
            .iter()
            .find(|p| p.name == leaf)
            .is_some_and(|p| p.kind == ProxyKind::Tailscale)
            && !self.tailscale.lock().unwrap().contains_key(&leaf)
        {
            return None;
        }
        Some(candidate)
    }
    /// Fails at once for a fake-IP address with no domain: dialing it would only
    /// time out, while a refusal makes the client resolve the name again.
    fn refuse_stale_fake(&self, target: &Target) -> Result<()> {
        if self.stale_fake(target) {
            bail!(
                "fake-IP {} has no domain (cached by the client across a restart); refusing it so the client re-resolves",
                target.host
            );
        }
        Ok(())
    }
    pub fn restore_target(&self, target: &Target) -> Target {
        if let Some(name) = target.ip().and_then(|ip| self.resolver.original(ip)) {
            Target {
                host: name,
                port: target.port,
            }
        } else {
            target.clone()
        }
    }
    /// Whether the referenced routing files are present and current.
    pub fn resource_freshness(&self) -> Result<Freshness> {
        let mut config = self.config.clone();
        config.rules = self.policy.read().unwrap().raw_rules.to_vec();
        resources::freshness(&config)
    }
    pub async fn prepare_resources(&self, refresh: bool) -> Result<()> {
        if !*self.lifecycle.lock().unwrap() {
            let _ = self.load_profile();
        }
        self.prepare_resources_with(refresh, resources::LoadMode::Required)
            .await
    }
    async fn prepare_resources_with(&self, refresh: bool, mode: resources::LoadMode) -> Result<()> {
        let _loading = self.resource_loading.lock().await;
        let mut config = self.config.clone();
        config.rules = self.policy.read().unwrap().raw_rules.to_vec();
        let previous = self.resources.read().unwrap().clone();
        let next = Arc::new(
            resources::Resources::load_with(
                &config,
                &self.resolver,
                &self.hooks,
                refresh,
                &previous,
                Some(self),
                mode,
            )
            .await?,
        );
        let loaded_shares_dns = self.resolver.is_configured() && next.shares_dns(&previous);
        drop(previous);
        let raw_rules = self.policy.read().unwrap().raw_rules.clone();
        let (next_with_geo, rules) = if mode != resources::LoadMode::Cached {
            let next = next.clone();
            let config = config.clone();
            let raw_rules = raw_rules.clone();
            tokio::task::spawn_blocking(move || -> Result<_> {
                let next_with_geo = next.with_cached_geo(&config, &raw_rules);
                let rules = next_with_geo.rules(&raw_rules)?;
                Ok((next_with_geo, rules))
            })
            .await
            .map_err(|e| anyhow::anyhow!("resource rule build task failed: {e}"))??
        } else {
            let next_with_geo = next.with_cached_geo(&config, &raw_rules);
            let rules = next_with_geo.rules(&raw_rules)?;
            (next_with_geo, rules)
        };
        let mut resources = self.resources.write().unwrap();
        let mut policy = self.policy.write().unwrap();
        let (next_with_geo, rules) = if Arc::ptr_eq(&policy.raw_rules, &raw_rules) {
            (next_with_geo, rules)
        } else {
            let next_with_geo = next.with_cached_geo(&config, &policy.raw_rules);
            let rules = next_with_geo.rules(&policy.raw_rules)?;
            (next_with_geo, rules)
        };
        let clear_dns = !loaded_shares_dns || !Arc::ptr_eq(&next, &next_with_geo);
        let network = self.network.read().unwrap().1;
        self.resolver.configure_with(
            &config.hosts,
            network.map(|index| &config.network_overrides[index]),
            &next_with_geo,
            clear_dns,
        )?;
        // Read after the new lists are live, so a concurrent change of the
        // allowlist reaches them either here or in set_adblock_allow.
        if let Some(filter) = &next_with_geo.adblock {
            filter.set_allow(&self.adblock_allow.read().unwrap());
        }
        self.mitm.set_module_hosts(
            next_with_geo
                .rewrite
                .as_ref()
                .map(|r| r.hostnames.clone())
                .unwrap_or_default(),
        );
        self.mark_networks(&rules);
        policy.rules = Arc::from(rules);
        *resources = next_with_geo;
        self.bump_policy_epoch();
        Ok(())
    }
    pub(crate) async fn route_decision(
        &self,
        target: &Target,
        network: &str,
    ) -> Result<RouteDecision> {
        Ok(self
            .trace_route(target, None, network, true)
            .await?
            .decision)
    }
    /// Routes `target` like a connection would. `address` is the IP the client
    /// dialed when `target` names a sniffed domain instead: IP rules still
    /// match it, as in mihomo. `record` counts an ad block hit; route tests
    /// leave the counters alone.
    async fn trace_route(
        &self,
        target: &Target,
        address: Option<std::net::IpAddr>,
        network: &str,
        record: bool,
    ) -> Result<Trace> {
        // Ad blocking precedes every rule and mode. DNS already refused the
        // listed names, so this catches apps that resolved them some other
        // way, plus HTTPDNS endpoints, listed addresses and QUIC to bare
        // addresses (fake IPs are restored to names before routing).
        if let Some(filter) = self.resolver.adblock()
            && let Some(block) = filter.refuses(&target.host, target.port, network)
        {
            if record {
                self.resolver
                    .adblock_stats
                    .record(&target.host, "connection");
            }
            return Ok(Trace::new("REJECT", "REJECT", block.matched(), None));
        }
        if let Some(rewriter) = self.rewriter()
            && let Some(module) = rewriter.rejecting_module(&target.host)
        {
            if record {
                self.rewrite_stats
                    .record_action(module, "module-reject", &target.host);
            }
            return Ok(Trace::new("REJECT", "REJECT", "Module(REJECT)", None));
        }
        let (mode, rules, raw_rules, epoch) = {
            let p = self.policy.read().unwrap();
            (
                p.mode.clone(),
                Arc::clone(&p.rules),
                Arc::clone(&p.raw_rules),
                self.policy_epoch.load(Ordering::Acquire),
            )
        };
        if mode == Mode::Direct {
            return Ok(Trace::new("DIRECT", "DIRECT", "Mode(Direct)", None));
        }
        if mode == Mode::Global {
            return Ok(Trace::new(
                self.leaf("GLOBAL")?,
                "GLOBAL",
                "Mode(Global)",
                None,
            ));
        }
        let initial_ip = target.ip().or(address);
        let mut ip = initial_ip;
        let mut resolved = ip.is_some();
        let mut looked_up = false;
        let lower_host = LowerHost::new(&target.host);
        let host = lower_host.as_str();
        if let Some(cached) =
            self.route_cache
                .lock()
                .unwrap()
                .get(epoch, host, target.port, network, initial_ip)
        {
            return Ok(cached);
        }
        let host_ctx = HostMatchCtx::new(host);
        for (index, rule) in rules.iter().enumerate() {
            let mut matched = rule.matcher.evaluate_with_ctx(
                &host_ctx,
                ip,
                target.port,
                network,
                !rule.no_resolve && !resolved,
            );
            if matched.is_none() && !rule.no_resolve && !resolved {
                ip = self
                    .resolver
                    .lookup(&target.host, target.port)
                    .await
                    .ok()
                    .and_then(|v| v.first().map(SocketAddr::ip));
                resolved = true;
                looked_up = true;
                matched =
                    rule.matcher
                        .evaluate_with_ctx(&host_ctx, ip, target.port, network, false);
            }
            if matched == Some(true) {
                let mut trace = Trace::new(
                    self.leaf(&rule.target)?,
                    rule.target.clone(),
                    raw_rules
                        .get(index)
                        .map(|raw| describe_rule(raw, &rule.target))
                        .unwrap_or_else(|| "Match".into()),
                    ip,
                );
                trace.index = Some(index);
                trace.looked_up = looked_up;
                if self.policy_epoch.load(Ordering::Acquire) == epoch {
                    self.route_cache.lock().unwrap().insert(
                        epoch,
                        host,
                        target.port,
                        network,
                        initial_ip,
                        trace.clone(),
                    );
                }
                return Ok(trace);
            }
        }
        let mut trace = Trace::new("DIRECT", "DIRECT", "Fallback", ip);
        trace.looked_up = looked_up;
        if self.policy_epoch.load(Ordering::Acquire) == epoch {
            self.route_cache.lock().unwrap().insert(
                epoch,
                host,
                target.port,
                network,
                initial_ip,
                trace.clone(),
            );
        }
        Ok(trace)
    }
    #[cfg(test)]
    async fn route(&self, target: &Target, network: &str) -> Result<String> {
        Ok(self.route_decision(target, network).await?.node)
    }
    fn leaf(&self, name: &str) -> Result<String> {
        Ok(self.chain(name)?.pop().unwrap_or_default())
    }
    /// `name` followed by each group's selection down to the node it uses.
    fn chain(&self, name: &str) -> Result<Vec<String>> {
        let policy = self.policy.read().unwrap();
        let mut name = name.to_owned();
        if name == "GLOBAL" {
            name = self
                .config
                .proxy_groups
                .first()
                .map(|g| g.name.clone())
                .or_else(|| self.config.proxies.first().map(|p| p.name.clone()))
                .unwrap_or("DIRECT".into());
        }
        let mut chain = vec![name];
        for _ in 0..=self.config.proxy_groups.len() {
            let Some(current) = chain.last() else {
                return Ok(chain);
            };
            match policy.selection.get(current) {
                Some(selected) => chain.push(selected.clone()),
                None => return Ok(chain),
            }
        }
        bail!("group cycle")
    }
    fn bump_policy_epoch(&self) {
        self.policy_epoch.fetch_add(1, Ordering::AcqRel);
    }
    fn note_dial(&self) {
        let now_ms = self.started_at.elapsed().as_millis() as u64;
        let prev_ms = self.last_dial_ms.swap(now_ms, Ordering::AcqRel);
        if now_ms.saturating_sub(prev_ms) >= URL_TEST_IDLE_TIMEOUT.as_millis() as u64 {
            self.url_test_wake.notify_waiters();
        }
    }
    fn dial_idle_elapsed(&self) -> Duration {
        let now_ms = self.started_at.elapsed().as_millis() as u64;
        let last_ms = self.last_dial_ms.load(Ordering::Acquire);
        Duration::from_millis(now_ms.saturating_sub(last_ms))
    }
    fn evict_idle_hysteria2(&self) {
        self.evict_idle_hysteria2_within(HYSTERIA2_IDLE_TIMEOUT);
    }
    fn evict_idle_hysteria2_within(&self, idle_timeout: Duration) {
        let epoch = *self.network_epoch.borrow();
        let slots: Vec<Hysteria2Slot> = self.hysteria2.lock().unwrap().values().cloned().collect();
        for slot in slots {
            if let Ok(mut guard) = slot.try_lock()
                && let Some(entry) = guard.as_ref()
            {
                let stale = entry.epoch != epoch || !entry.client.is_alive();
                let idle = entry.active.load(Ordering::Acquire) == 0
                    && entry.last_used.elapsed() >= idle_timeout;
                if (stale || idle)
                    && let Some(removed) = guard.take()
                {
                    removed.client.close();
                }
            }
        }
    }
    pub fn select(&self, group: &str, name: &str) -> Result<()> {
        let config = self
            .config
            .proxy_groups
            .iter()
            .find(|g| g.name == group)
            .context("group not found")?;
        ensure!(
            config.proxies.iter().any(|p| p == name),
            "node not in group"
        );
        let changed = {
            let mut policy = self.policy.write().unwrap();
            let previous = policy.selection.insert(group.into(), name.into());
            let changed = previous.as_deref() != Some(name);
            if changed {
                self.bump_policy_epoch();
            }
            changed
        };
        if changed {
            self.traffic.lock().unwrap().cancel_by_chain(group);
        }
        self.save_profile()?;
        Ok(())
    }
    pub fn set_mode(&self, mode: Mode) {
        let mut policy = self.policy.write().unwrap();
        policy.mode = mode;
        self.bump_policy_epoch();
    }
    pub fn replace_rules(&self, rules: impl AsRef<[String]>) -> Result<()> {
        self.update_policy(None, Some(rules.as_ref().to_vec()))
    }
    pub fn update_policy(&self, mode: Option<Mode>, rules: Option<Vec<String>>) -> Result<()> {
        let update_rules = rules.is_some();
        let mut cfg = self.config.clone();
        if let Some(rules) = rules {
            cfg.rules = rules;
        } else {
            cfg.rules = self.policy.read().unwrap().raw_rules.to_vec();
        }
        if let Some(mode) = &mode {
            cfg.mode = mode.clone();
        }
        cfg.validate()?;
        let prepared = if update_rules {
            let current = self.resources.read().unwrap().clone();
            let updated = current.with_cached_geo(&cfg, &cfg.rules);
            Some((current, updated))
        } else {
            None
        };
        let mut resources = self.resources.write().unwrap();
        let mut policy = self.policy.write().unwrap();
        let next_resources = match prepared {
            Some((current, updated)) if Arc::ptr_eq(&*resources, &current) => updated,
            Some(_) => resources.with_cached_geo(&cfg, &cfg.rules),
            None => resources.clone(),
        };
        let rules = next_resources.rules(&cfg.rules)?;
        if update_rules {
            if !Arc::ptr_eq(&*resources, &next_resources) {
                *resources = next_resources;
            }
            self.mark_networks(&rules);
            policy.rules = Arc::from(rules);
            policy.raw_rules = Arc::from(cfg.rules);
            if resources.incomplete() {
                self.resource_notify.notify_one();
            }
        }
        if let Some(mode) = mode {
            policy.mode = mode;
        }
        self.bump_policy_epoch();
        Ok(())
    }
    pub fn configuration(&self) -> serde_json::Value {
        let mut config = serde_json::to_value(&self.config).unwrap_or_default();
        let policy = self.policy.read().unwrap_or_else(|e| e.into_inner());
        config["mode"] = serde_json::to_value(&policy.mode).unwrap_or_default();
        config["rules"] = serde_json::to_value(policy.raw_rules.as_ref()).unwrap_or_default();
        config
    }
    /// Lightweight configuration subset for FFI snapshots: avoids serializing
    /// thousands of rules, hosts, and DNS sections on every poll.
    pub fn snapshot_config(&self) -> serde_json::Value {
        let mode = self.policy.read().unwrap().mode.clone();
        serde_json::json!({
            "mode": mode,
            "proxy-groups": &self.config.proxy_groups,
            "proxies": &self.config.proxies,
        })
    }
    /// Current routing mode without constructing a `serde_json::Value` DOM.
    pub fn current_mode(&self) -> Mode {
        self.policy.read().unwrap().mode.clone()
    }
    /// Immutable proxy groups and proxies slices for one-time FFI fragment caching.
    pub fn groups_and_proxies(&self) -> (&[clyntis_config::Group], &[clyntis_config::Proxy]) {
        (&self.config.proxy_groups, &self.config.proxies)
    }
    pub fn selections(&self) -> HashMap<String, String> {
        self.policy.read().unwrap().selection.clone()
    }
    async fn raw_tcp(&self, target: &Target) -> Result<tokio::net::TcpStream> {
        let addresses = self.resolver.lookup(&target.host, target.port).await?;
        let stream = self.connect_addresses(addresses, false, "").await?;
        if let (Ok(local), Ok(remote)) = (stream.local_addr(), stream.peer_addr()) {
            tracing::info!(
                "[OUTBOUND] {} --> {} using DIRECT for {}",
                local,
                remote,
                target
            );
        }
        Ok(stream)
    }
    async fn connect_addresses(
        &self,
        mut addresses: Vec<SocketAddr>,
        tfo: bool,
        ip_version: &str,
    ) -> Result<tokio::net::TcpStream> {
        match ip_version {
            "ipv4" => addresses.retain(SocketAddr::is_ipv4),
            "ipv6" => addresses.retain(SocketAddr::is_ipv6),
            "ipv4-prefer" => addresses.sort_by_key(|a| a.is_ipv6()),
            "ipv6-prefer" => addresses.sort_by_key(|a| a.is_ipv4()),
            _ => addresses = interleave_addresses(addresses),
        }
        addresses.truncate(32);
        if self.config.tcp_concurrent {
            use futures_util::{StreamExt, stream::FuturesUnordered};
            let mut attempts = FuturesUnordered::new();
            for (index, addr) in addresses.into_iter().enumerate() {
                attempts.push(async move {
                    if index > 0 {
                        tokio::time::sleep(Duration::from_millis(50 * index as u64)).await;
                    }
                    let result = tokio::time::timeout(
                        Duration::from_secs(5),
                        clyntis_platform::tcp_connect_options(
                            addr,
                            &*self.hooks,
                            self.config.keep_alive_interval,
                            tfo,
                        ),
                    )
                    .await;
                    (addr, result)
                });
            }
            let mut last = anyhow::anyhow!("no destination address");
            while let Some((addr, result)) = attempts.next().await {
                match result {
                    Ok(Ok(stream)) => return Ok(stream),
                    Ok(Err(error)) => {
                        tracing::debug!(%addr, %error, "TCP connect failed");
                        last = error.context(format!("TCP connect to {addr}"));
                    }
                    Err(_) => {
                        tracing::debug!(%addr, "TCP connect timed out");
                        last = anyhow::anyhow!("TCP connect to {addr} timed out");
                    }
                }
            }
            return Err(last);
        }
        let mut last = anyhow::anyhow!("no destination address");
        for addr in addresses {
            match tokio::time::timeout(
                Duration::from_secs(5),
                clyntis_platform::tcp_connect_options(
                    addr,
                    &*self.hooks,
                    self.config.keep_alive_interval,
                    tfo,
                ),
            )
            .await
            {
                Ok(Ok(s)) => return Ok(s),
                Ok(Err(error)) => {
                    tracing::debug!(%addr, %error, "TCP connect failed");
                    last = error.context(format!("TCP connect to {addr}"));
                }
                Err(_) => {
                    tracing::debug!(%addr, "TCP connect timed out");
                    last = anyhow::anyhow!("TCP connect to {addr} timed out");
                }
            }
        }
        Err(last)
    }
    fn dial_proxy_stream<'a>(
        &'a self,
        via_name: &'a str,
        target: Target,
        depth: usize,
    ) -> DialProxyFuture<'a> {
        Box::pin(async move {
            ensure!(
                depth < MAX_DIALER_PROXY_DEPTH,
                "dialer-proxy chain too deep or cyclic (max {MAX_DIALER_PROXY_DEPTH} hops) at `{via_name}`"
            );
            let leaf = self.leaf(via_name)?;
            if leaf == "DIRECT" {
                let stream = self.raw_tcp(&target).await?;
                let local_ip = stream.local_addr().ok().map(|a| a.ip());
                return Ok((Box::new(stream) as BoxStream, local_ip));
            }
            if leaf == "REJECT" {
                bail!("dialer-proxy `{via_name}` resolved to REJECT");
            }
            let proxy = self
                .config
                .proxies
                .iter()
                .find(|p| p.name == leaf)
                .with_context(|| format!("dialer-proxy `{via_name}` -> `{leaf}` not found"))?;
            match proxy.kind {
                ProxyKind::Vless => self.vless_stream(proxy, &target, 1, depth + 1).await,
                ProxyKind::Tailscale => {
                    let node = self
                        .tailscale
                        .lock()
                        .unwrap()
                        .get(leaf.as_str())
                        .cloned()
                        .context(if self.config.tailscale_enable {
                            "Tailscale proxy is not running"
                        } else {
                            "Tailscale is turned off in the settings"
                        })?;
                    Ok((node.dial(&target.host, target.port).await?, None))
                }
                ProxyKind::Hysteria2 => Ok((self.hysteria2_stream(proxy, &target).await?, None)),
                ProxyKind::Trojan => {
                    bail!("configured outbound protocol is unavailable in this build")
                }
            }
        })
    }
    async fn vless_stream(
        &self,
        proxy: &clyntis_config::Proxy,
        target: &Target,
        command: u8,
        depth: usize,
    ) -> Result<(BoxStream, Option<std::net::IpAddr>)> {
        let via = proxy
            .dialer_proxy
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        if proxy.network == "grpc" {
            let stream = clyntis_protocol::vless::connect_lazy_with_options(
                proxy,
                target,
                command,
                &self.config.global_client_fingerprint,
                self.clock.clone(),
                move || async move {
                    if let Some(via_name) = via {
                        let server_target = Target::new(&proxy.server, proxy.port)?;
                        tracing::info!(
                            "[OUTBOUND] dialing {}({}:{}) via {} for {}",
                            proxy.name,
                            proxy.server,
                            proxy.port,
                            via_name,
                            target
                        );
                        return self
                            .dial_proxy_stream(via_name, server_target, depth)
                            .await
                            .map(|(stream, _)| stream);
                    }
                    let mut addresses = self
                        .resolver
                        .lookup_proxy(&proxy.server, proxy.port)
                        .await?;
                    addresses.truncate(32);
                    let socket = self
                        .connect_addresses(addresses, proxy.tfo, &proxy.ip_version)
                        .await?;
                    if let (Ok(local), Ok(remote)) = (socket.local_addr(), socket.peer_addr()) {
                        tracing::info!(
                            "[OUTBOUND] {} --> {} connecting {}({}:{}) for {}",
                            local,
                            remote,
                            proxy.name,
                            proxy.server,
                            proxy.port,
                            target
                        );
                    }
                    Ok(Box::new(socket) as BoxStream)
                },
            )
            .await?;
            return Ok((stream, None));
        }
        if let Some(via_name) = via {
            let server_target = Target::new(&proxy.server, proxy.port)?;
            tracing::info!(
                "[OUTBOUND] dialing {}({}:{}) via {} for {}",
                proxy.name,
                proxy.server,
                proxy.port,
                via_name,
                target
            );
            let (socket, local_ip) = self
                .dial_proxy_stream(via_name, server_target, depth)
                .await?;
            let stream = clyntis_protocol::vless::connect_with_options(
                socket,
                proxy,
                target,
                command,
                &self.config.global_client_fingerprint,
                self.clock.clone(),
            )
            .await?;
            return Ok((stream, local_ip));
        }
        let mut addresses = self
            .resolver
            .lookup_proxy(&proxy.server, proxy.port)
            .await?;
        addresses.truncate(32);
        let mut last = anyhow::anyhow!("no destination address");
        while !addresses.is_empty() {
            let socket = match self
                .connect_addresses(addresses.clone(), proxy.tfo, &proxy.ip_version)
                .await
            {
                Ok(socket) => socket,
                Err(error) => return Err(error),
            };
            let local = socket.local_addr().ok();
            let peer = socket.peer_addr().ok();
            if let (Some(local), Some(remote)) = (local, peer) {
                tracing::info!(
                    "[OUTBOUND] {} --> {} connecting {}({}:{}) for {}",
                    local,
                    remote,
                    proxy.name,
                    proxy.server,
                    proxy.port,
                    target
                );
            }
            match clyntis_protocol::vless::connect_with_options(
                socket,
                proxy,
                target,
                command,
                &self.config.global_client_fingerprint,
                self.clock.clone(),
            )
            .await
            {
                Ok(stream) => return Ok((stream, local.map(|addr| addr.ip()))),
                Err(error) => {
                    if let Some(remote) = peer {
                        tracing::warn!(
                            "[OUTBOUND] {} handshake failed using {} for {}: {:#}",
                            remote,
                            proxy.name,
                            target,
                            error
                        );
                    }
                    last = error;
                }
            }
            if let Some(peer) = peer {
                addresses.retain(|address| *address != peer);
            } else {
                addresses.remove(0);
            }
        }
        Err(last)
    }
    /// The proxy's live Hysteria2 connection, or a new one.
    async fn hysteria2_client(
        &self,
        proxy: &clyntis_config::Proxy,
        target: &Target,
    ) -> Result<(Arc<clyntis_protocol::hysteria2::Client>, ActiveGuard)> {
        if proxy
            .dialer_proxy
            .as_deref()
            .is_some_and(|via| !via.trim().is_empty())
        {
            bail!(
                "proxy `{}`: dialer-proxy chaining is not supported for hysteria2 UDP transport",
                proxy.name
            );
        }
        let epoch = *self.network_epoch.borrow();
        let slot = self
            .hysteria2
            .lock()
            .unwrap()
            .entry(proxy.name.clone())
            .or_default()
            .clone();
        let mut slot = slot.lock().await;
        if let Some(entry) = slot.as_mut() {
            let stale = entry.epoch != epoch || !entry.client.is_alive();
            let idle = entry.active.load(Ordering::Acquire) == 0
                && entry.last_used.elapsed() >= HYSTERIA2_IDLE_TIMEOUT;
            if !stale && !idle {
                entry.last_used = Instant::now();
                entry.active.fetch_add(1, Ordering::AcqRel);
                return Ok((entry.client.clone(), ActiveGuard(entry.active.clone())));
            }
            if let Some(removed) = slot.take() {
                removed.client.close();
            }
        }
        let mut addresses: Vec<std::net::IpAddr> = self
            .resolver
            .lookup_proxy(&proxy.server, proxy.port)
            .await?
            .into_iter()
            .map(|a| a.ip())
            .collect();
        match proxy.ip_version.as_str() {
            "ipv4" => addresses.retain(std::net::IpAddr::is_ipv4),
            "ipv6" => addresses.retain(std::net::IpAddr::is_ipv6),
            "ipv6-prefer" => addresses.sort_by_key(std::net::IpAddr::is_ipv4),
            _ => addresses.sort_by_key(std::net::IpAddr::is_ipv6),
        }
        let mut options = clyntis_protocol::hysteria2::Options::from_proxy(
            proxy,
            addresses,
            &self.config.global_client_fingerprint,
        )?;
        options.compact = self.config.internal_host_packet_io;
        let hooks = self.hooks.clone();
        let bind: clyntis_protocol::hysteria2::Binder = Arc::new(move |server: SocketAddr| {
            let local = if server.is_ipv4() {
                SocketAddr::from(([0, 0, 0, 0], 0))
            } else {
                SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, 0))
            };
            clyntis_platform::udp_bind_for(local, Some(server), &*hooks)
                .and_then(|socket| Ok(socket.into_std()?))
                .map_err(std::io::Error::other)
        });
        let client = Arc::new(
            clyntis_protocol::hysteria2::Client::connect(&options, bind, self.clock.clone())
                .await
                .with_context(|| format!("Hysteria2 {}", proxy.name))?,
        );
        tracing::info!(
            "[OUTBOUND] connected {}({}) for {}",
            proxy.name,
            client.remote,
            target
        );
        let active = Arc::new(AtomicUsize::new(1));
        *slot = Some(CachedHysteria2 {
            client: client.clone(),
            epoch,
            last_used: Instant::now(),
            active: active.clone(),
        });
        Ok((client, ActiveGuard(active)))
    }
    async fn hysteria2_stream(
        &self,
        proxy: &clyntis_config::Proxy,
        target: &Target,
    ) -> Result<BoxStream> {
        let (client, guard) = self.hysteria2_client(proxy, target).await?;
        match client.tcp(target).await {
            Ok(stream) => Ok(Box::new(TrackedStream {
                inner: stream,
                _guard: guard,
            })),
            // A connection that died since the last use: one fresh attempt.
            Err(_) if !client.is_alive() => {
                drop(guard);
                let (client, guard) = self.hysteria2_client(proxy, target).await?;
                let stream = client.tcp(target).await?;
                Ok(Box::new(TrackedStream {
                    inner: stream,
                    _guard: guard,
                }))
            }
            Err(error) => Err(error),
        }
    }
    pub async fn dial(
        &self,
        target: &Target,
        selected: Option<&str>,
    ) -> Result<(BoxStream, String)> {
        let (stream, node, _) = self.dial_with_local_ip(target, selected).await?;
        Ok((stream, node))
    }
    pub(crate) async fn dial_with_local_ip(
        &self,
        target: &Target,
        selected: Option<&str>,
    ) -> Result<(BoxStream, String, Option<std::net::IpAddr>)> {
        let (stream, decision, local_ip) = tokio::select! {
            biased;
            _ = self.stop.cancelled() => bail!("core stopped"),
            result = tokio::time::timeout(Duration::from_secs(20), self.dial_inner(target, selected, "tcp")) => result??,
        };
        Ok((stream, decision.node, local_ip))
    }
    pub(crate) async fn dial_logged(
        &self,
        target: &Target,
        selected: Option<&str>,
        source: &str,
    ) -> Result<(BoxStream, Routed)> {
        let display_target = self.restore_target(target);
        let outcome = tokio::select! {
            biased;
            _ = self.stop.cancelled() => bail!("core stopped"),
            result = tokio::time::timeout(Duration::from_secs(20), self.dial_inner(&display_target, selected, "tcp")) => result?,
        };
        let (stream, decision, local_ip) = match outcome {
            Ok(dialed) => dialed,
            Err(error) => {
                // Refused connections are logged too, so REJECT rules show up.
                if let Some(Rejected(decision)) = error.downcast_ref::<Rejected>() {
                    Self::log_connection("TCP", source, &display_target, decision);
                    self.requests
                        .rejected("tcp", source, &display_target, decision);
                }
                return Err(error);
            }
        };
        Self::log_connection("TCP", source, &display_target, &decision);
        Ok((
            stream,
            Routed::new(&decision, source).with_local_ip(local_ip),
        ))
    }
    pub(crate) fn log_connection(
        network: &str,
        source: &str,
        target: &Target,
        decision: &RouteDecision,
    ) {
        let using = if decision.group == decision.node {
            decision.node.clone()
        } else {
            format!("{}[{}]", decision.group, decision.node)
        };
        // Ad blocks are frequent (an app retries each one), so they go to
        // debug; info gets a periodic summary instead.
        if decision.rule.starts_with("Adblock") {
            tracing::debug!(
                "[{}] {} --> {} match {} using {}",
                network,
                source,
                target,
                decision.rule,
                using
            );
        } else {
            tracing::info!(
                "[{}] {} --> {} match {} using {}",
                network,
                source,
                target,
                decision.rule,
                using
            );
        }
    }
    async fn dial_inner(
        &self,
        target: &Target,
        selected: Option<&str>,
        network: &str,
    ) -> Result<(BoxStream, RouteDecision, Option<std::net::IpAddr>)> {
        self.note_dial();
        let target = self.restore_target(target);
        self.refuse_stale_fake(&target)?;
        // A served tailnet address sits on the point-to-point TUN, so the
        // kernel sends this device's own connections to it here instead of
        // delivering them. Deliver them to the same port on loopback, as
        // Tailscale does for a node's own address.
        if let Some(std::net::IpAddr::V4(ip)) = target.ip()
            && self.tailnet_serve_addresses().contains(&ip)
        {
            let local = std::net::SocketAddr::from(([127, 0, 0, 1], target.port));
            let stream = tokio::time::timeout(
                Duration::from_secs(5),
                tokio::net::TcpStream::connect(local),
            )
            .await
            .context("this device's tailnet address timed out")??;
            let decision = RouteDecision {
                node: "DIRECT".into(),
                group: "DIRECT".into(),
                rule: "TailnetSelf".into(),
            };
            return Ok((Box::new(stream), decision, None));
        }
        let decision = match selected {
            Some(n) => RouteDecision {
                node: self.leaf(n)?,
                group: n.into(),
                rule: "Selected".into(),
            },
            None => self.route_decision(&target, network).await?,
        };
        let name = &decision.node;
        let (stream, local_ip) = tokio::time::timeout(Duration::from_secs(20), async {
            if name == "DIRECT" {
                let stream = self.raw_tcp(&target).await?;
                let local_ip = stream.local_addr().ok().map(|addr| addr.ip());
                return Ok::<(BoxStream, Option<std::net::IpAddr>), anyhow::Error>((
                    Box::new(stream),
                    local_ip,
                ));
            }
            if name == "REJECT" {
                return Err(Rejected(decision.clone()).into());
            }
            let p = self
                .config
                .proxies
                .iter()
                .find(|p| p.name == name.as_str())
                .context("proxy not found")?;
            match p.kind {
                ProxyKind::Vless => self.vless_stream(p, &target, 1, 0).await,
                ProxyKind::Tailscale => {
                    let node = self
                        .tailscale
                        .lock()
                        .unwrap()
                        .get(name.as_str())
                        .cloned()
                        .context(if self.config.tailscale_enable {
                            "Tailscale proxy is not running"
                        } else {
                            "Tailscale is turned off in the settings"
                        })?;
                    Ok((node.dial(&target.host, target.port).await?, None))
                }
                ProxyKind::Hysteria2 => Ok((self.hysteria2_stream(p, &target).await?, None)),
                ProxyKind::Trojan => {
                    bail!("configured outbound protocol is unavailable in this build")
                }
            }
        })
        .await??;
        Ok((stream, decision, local_ip))
    }
    pub(crate) fn bind_direct_udp(
        &self,
        bind: SocketAddr,
        dest: Option<SocketAddr>,
    ) -> Result<tokio::net::UdpSocket> {
        clyntis_platform::udp_bind_for(bind, dest, &*self.hooks)
    }
    pub(crate) fn bind_direct_udp_avoiding_port(
        &self,
        bind: SocketAddr,
        dest: Option<SocketAddr>,
        avoid_port: Option<u16>,
    ) -> Result<tokio::net::UdpSocket> {
        let first = self.bind_direct_udp(bind, dest)?;
        #[cfg(any(target_os = "macos", target_os = "ios"))]
        {
            rebind_udp_avoiding_port(first, bind, avoid_port, || self.bind_direct_udp(bind, dest))
        }
        #[cfg(not(any(target_os = "macos", target_os = "ios")))]
        {
            let _ = avoid_port;
            Ok(first)
        }
    }
    fn udp_global_id(&self, source: &str) -> [u8; 8] {
        let mut digest = Sha256::new();
        digest.update(self.xudp_key);
        digest.update(source.as_bytes());
        let digest = digest.finalize();
        let mut global_id = [0; 8];
        global_id.copy_from_slice(&digest[..8]);
        global_id
    }
    /// Evaluates routing, Fake-IP restoration, QUIC SNI sniffing across one or
    /// more opening datagrams, adblock, and MITM QUIC blocking for a UDP flow.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) async fn route_udp_with_packets(
        &self,
        target: &Target,
        source: Option<&str>,
        initial_packets: &[&[u8]],
    ) -> Result<UdpRoute> {
        tokio::select! {
            biased;
            _ = self.stop.cancelled() => bail!("core stopped"),
            result = tokio::time::timeout(
                Duration::from_secs(20),
                self.route_udp_inner(target, source, initial_packets),
            ) => result?,
        }
    }
    /// Evaluates routing, Fake-IP restoration, QUIC SNI sniffing, adblock, and
    /// MITM QUIC blocking for a UDP flow. Logs and records rejected flows and
    /// returns `Err(Rejected(decision).into())` when refused.
    pub(crate) async fn route_udp(
        &self,
        target: &Target,
        source: Option<&str>,
        initial_payload: Option<&[u8]>,
    ) -> Result<UdpRoute> {
        let initial_packets = initial_payload.as_slice();
        self.route_udp_with_packets(target, source, initial_packets)
            .await
    }
    /// Opens a tracked UDP session for an already-evaluated [`UdpRoute`],
    /// avoiding duplicate rule/adblock evaluation when a caller handles
    /// `DIRECT` separately and delegates proxy routes here.
    pub(crate) async fn datagram_for_routed(
        self: &Arc<Self>,
        route: UdpRoute,
        source: Option<&str>,
    ) -> Result<Arc<dyn Datagram>> {
        let global_id = source.map(|s| self.udp_global_id(s));
        tokio::select! {
            biased;
            _ = self.stop.cancelled() => bail!("core stopped"),
            result = tokio::time::timeout(
                Duration::from_secs(20),
                self.datagram_open_inner(route, global_id, source),
            ) => result?,
        }
    }
    pub async fn datagram(self: &Arc<Self>, target: &Target) -> Result<Arc<dyn Datagram>> {
        self.datagram_with_global_id(target, None, None, None).await
    }
    pub async fn datagram_with_initial(
        self: &Arc<Self>,
        target: &Target,
        initial_payload: &[u8],
    ) -> Result<Arc<dyn Datagram>> {
        self.datagram_with_global_id(target, None, None, Some(initial_payload))
            .await
    }
    pub(crate) async fn datagram_for_source(
        self: &Arc<Self>,
        target: &Target,
        source: &str,
    ) -> Result<Arc<dyn Datagram>> {
        let global_id = self.udp_global_id(source);
        self.datagram_with_global_id(target, Some(global_id), Some(source), None)
            .await
    }
    pub(crate) async fn datagram_for_source_with_initial(
        self: &Arc<Self>,
        target: &Target,
        source: &str,
        initial_payload: &[u8],
    ) -> Result<Arc<dyn Datagram>> {
        let global_id = self.udp_global_id(source);
        self.datagram_with_global_id(target, Some(global_id), Some(source), Some(initial_payload))
            .await
    }
    async fn route_udp_inner(
        &self,
        target: &Target,
        source: Option<&str>,
        initial_packets: &[&[u8]],
    ) -> Result<UdpRoute> {
        self.note_dial();
        let target = self.restore_target(target);
        self.refuse_stale_fake(&target)?;
        let mut route_target = target.clone();
        let mut dialed_ip = None;
        let mut override_destination = false;
        let sniffer = &self.config.sniffer;
        if sniffer.enable
            && !initial_packets.is_empty()
            && !sniffer
                .skip_domain
                .iter()
                .any(|p| sniffer_domain_match(p, &target.host))
            && (target.ip().is_some()
                || sniffer
                    .force_domain
                    .iter()
                    .any(|p| sniffer_domain_match(p, &target.host)))
            && let Some(quic_rule) = sniffer
                .sniff
                .iter()
                .find(|(kind, _)| kind.eq_ignore_ascii_case("QUIC"))
                .map(|(_, settings)| settings)
            // An entry without ports sniffs QUIC's standard port, as in mihomo.
            && (if quic_rule.ports.is_empty() {
                target.port == 443
            } else {
                quic_rule.ports.iter().any(|r| r.contains(target.port))
            })
        {
            let mut reassembler = sniff::QuicInitialReassembler::new();
            let mut sniffed = None;
            for payload in initial_packets {
                if let Some(sni) = reassembler.push(payload) {
                    sniffed = Some(sni);
                    break;
                }
                if reassembler.is_done() {
                    break;
                }
            }
            if let Some(sni) = sniffed
                && !sniffer
                    .skip_domain
                    .iter()
                    .any(|p| sniffer_domain_match(p, &sni))
            {
                dialed_ip = target.ip();
                route_target.host = sni;
                override_destination = quic_rule.override_destination;
            }
        }
        let source = source.map(|source| {
            source
                .split_once(':')
                .map(|(_, value)| value)
                .unwrap_or(source)
        });
        let mut decision = self
            .trace_route(&route_target, dialed_ip, "udp", true)
            .await?
            .decision;
        // QUIC fallback for MITM is an explicit policy; preserve prior
        // REJECT decisions (adblock, module reject, user rules).
        if decision.node != "REJECT"
            && route_target.port == 443
            && self.mitm.blocks_quic(&route_target.host)
        {
            decision = RouteDecision {
                node: "REJECT".into(),
                group: "REJECT".into(),
                rule: "MITM(QUIC)".into(),
            };
        }
        if decision.node == "REJECT" {
            if let Some(source) = source {
                Self::log_connection("UDP", source, &route_target, &decision);
            }
            self.requests
                .rejected("udp", source.unwrap_or_default(), &route_target, &decision);
            // Typed so the TUN can answer the app with an ICMP error.
            return Err(Rejected(decision).into());
        }
        let destination = if override_destination {
            route_target.clone()
        } else {
            target
        };
        Ok(UdpRoute {
            decision,
            route_target,
            destination,
        })
    }
    async fn datagram_open_inner(
        self: &Arc<Self>,
        route: UdpRoute,
        global_id: Option<[u8; 8]>,
        source: Option<&str>,
    ) -> Result<Arc<dyn Datagram>> {
        let tun_avoid_port = parse_tun_source_port(source);
        let source = source.map(|source| {
            source
                .split_once(':')
                .map(|(_, value)| value)
                .unwrap_or(source)
        });
        let inner = self
            .datagram_inner_avoiding_port(
                &route.destination,
                &route.decision.node,
                global_id,
                tun_avoid_port,
            )
            .await?;
        if let Some(source) = source {
            Self::log_connection("UDP", source, &route.route_target, &route.decision);
        }
        let routed = Routed::new(&route.decision, source.unwrap_or_default());
        Ok(Arc::new(traffic::PacketSession {
            inner,
            tracker: traffic::Tracker::new(self.clone(), route.route_target, routed, "udp")?,
        }))
    }
    async fn datagram_with_global_id(
        self: &Arc<Self>,
        target: &Target,
        global_id: Option<[u8; 8]>,
        source: Option<&str>,
        initial_payload: Option<&[u8]>,
    ) -> Result<Arc<dyn Datagram>> {
        tokio::select! {
            biased;
            _ = self.stop.cancelled() => bail!("core stopped"),
            result = tokio::time::timeout(Duration::from_secs(20), async {
                let packets = initial_payload.as_slice();
                let route = self.route_udp_inner(target, source, packets).await?;
                self.datagram_open_inner(route, global_id, source).await
            }) => result?,
        }
    }
    #[cfg(test)]
    async fn datagram_inner(
        &self,
        target: &Target,
        name: &str,
        global_id: Option<[u8; 8]>,
    ) -> Result<Arc<dyn Datagram>> {
        self.datagram_inner_avoiding_port(target, name, global_id, None)
            .await
    }
    async fn datagram_inner_avoiding_port(
        &self,
        target: &Target,
        name: &str,
        global_id: Option<[u8; 8]>,
        avoid_port: Option<u16>,
    ) -> Result<Arc<dyn Datagram>> {
        if name == "REJECT" {
            bail!("UDP rejected");
        }
        if name == "DIRECT" {
            let remote = self
                .resolver
                .lookup(&target.host, target.port)
                .await?
                .into_iter()
                .next()
                .context("no UDP address")?;
            let bind = if remote.is_ipv4() {
                "0.0.0.0:0"
            } else {
                "[::]:0"
            }
            .parse()?;
            let socket = self.bind_direct_udp_avoiding_port(bind, Some(remote), avoid_port)?;
            socket.connect(remote).await?;
            if let Ok(local) = socket.local_addr() {
                tracing::info!(
                    "[OUTBOUND/UDP] {} --> {} using DIRECT for {}",
                    local,
                    remote,
                    target
                );
            }
            return Ok(Arc::new(DirectUdp {
                socket,
                target: target.clone(),
            }));
        }
        let proxy = self
            .config
            .proxies
            .iter()
            .find(|p| p.name == name)
            .context("proxy not found")?;
        ensure!(proxy.udp, "UDP disabled");
        match proxy.kind {
            ProxyKind::Vless => {
                if proxy.flow == "xtls-rprx-vision" && target.port == 443 {
                    bail!(
                        "XTLS Vision rejects UDP/443 traffic (use xtls-rprx-vision-udp443 to allow)"
                    );
                }
                let xudp = proxy.xudp
                    || proxy.packet_encoding.as_deref() == Some("xudp")
                    || matches!(
                        proxy.flow.as_str(),
                        "xtls-rprx-vision" | "xtls-rprx-vision-udp443"
                    );
                if xudp {
                    let slot = self
                        .xudp_pool
                        .lock()
                        .unwrap()
                        .entry(name.to_owned())
                        .or_default()
                        .clone();
                    let mut pool = slot.lock().await;
                    let session = if let Some(session) = pool
                        .get_available()
                        .and_then(|mux| mux.session(target.clone(), global_id).ok())
                    {
                        session
                    } else {
                        let (stream, _) = self.vless_stream(proxy, target, 3, 0).await?;
                        let mux = clyntis_protocol::xudp::Multiplexer::new(stream);
                        let session = mux.session(target.clone(), global_id)?;
                        pool.insert(&mux);
                        session
                    };
                    Ok(Arc::new(session))
                } else {
                    let (stream, _) = self.vless_stream(proxy, target, 2, 0).await?;
                    Ok(Arc::new(clyntis_protocol::vless::UdpSession::new(
                        stream,
                        target.clone(),
                    )))
                }
            }
            ProxyKind::Tailscale => {
                let node = self.tailscale.lock().unwrap().get(name).cloned().context(
                    if self.config.tailscale_enable {
                        "Tailscale proxy is not running"
                    } else {
                        "Tailscale is turned off in the settings"
                    },
                )?;
                tailscale::datagram(&node, target).await
            }
            ProxyKind::Hysteria2 => {
                let (client, guard) = self.hysteria2_client(proxy, target).await?;
                Ok(Arc::new(TrackedDatagram {
                    inner: client.udp()?,
                    _guard: guard,
                }))
            }
            ProxyKind::Trojan => {
                bail!("configured outbound protocol is unavailable in this build")
            }
        }
    }
    pub async fn relay(
        self: &Arc<Self>,
        inbound: BoxStream,
        target: Target,
        outbound: BoxStream,
        routed: Routed,
    ) -> Result<()> {
        match self.relay_io(inbound, target, outbound, routed).await {
            Err(error) if error.downcast_ref::<Cancelled>().is_some() => Ok(()),
            other => other,
        }
    }
    pub(crate) async fn relay_io<
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + PeerReset + Unpin,
    >(
        self: &Arc<Self>,
        inbound: S,
        target: Target,
        outbound: BoxStream,
        routed: Routed,
    ) -> Result<()> {
        // Record the domain behind a fake IP: paths that did not sniff still
        // carry the fake address here, although the dial already restored it.
        let target = self.restore_target(&target);
        let tracker = traffic::Tracker::new(self.clone(), target, routed, "tcp")?;
        let cancel = tracker.cancel();
        let state = tracker.state.clone();
        let mut outbound = traffic::Stream {
            inner: outbound,
            tracker,
        };
        let mut inbound = traffic::EofWatch {
            inner: inbound,
            state: state.clone(),
        };
        // Application silence is valid for SSE and other long-lived streams.
        // TCP keepalive detects dead peers; only EOF, I/O errors or explicit
        // cancellation tear down an otherwise healthy relay on desktops.
        let limits = self.relay_limits();
        let expired = async {
            match limits {
                Some(limits) => traffic::idle_expired(&state, limits).await,
                None => std::future::pending().await,
            }
        };
        let mut cancelled = false;
        let outcome = tokio::select! {
            // Closed by a network change, the controller or a stopping core.
            _ = cancel.cancelled() => {
                cancelled = true;
                Ok("cancelled")
            }
            reason = expired => Ok(reason),
            result = tokio::io::copy_bidirectional(&mut inbound, &mut outbound) => result.map(|_| "closed"),
        };
        if cancelled {
            inbound.inner.reset_peer();
        }
        log_close(&state, &outcome);
        if cancelled {
            return Err(Cancelled.into());
        }
        outcome.map(drop).map_err(Into::into)
    }
}
/// Relays that lived this long are logged when they close, however they end.
const LONG_RELAY: Duration = Duration::from_secs(5 * 60);
/// One line per relay that ended other than by a normal close of a short
/// connection: with only the opening lines in the log, a connection that an
/// app kept reopening, or one that died after an hour, left no trace of how
/// long it lasted, what it moved or why it ended.
pub(crate) fn log_close(state: &traffic::State, outcome: &std::io::Result<&'static str>) {
    let lifetime = state.lifetime();
    let info = state.snapshot();
    let node = info.chains.first().map(String::as_str).unwrap_or_default();
    let reason = match outcome {
        Ok(reason) => std::borrow::Cow::Borrowed(*reason),
        Err(error) => std::borrow::Cow::Owned(error.to_string()),
    };
    state.set_reason(&reason);
    let notable = !matches!(outcome, Ok("closed")) || lifetime >= LONG_RELAY;
    let secs = lifetime.as_secs();
    if notable {
        tracing::info!(
            "[CLOSE] {} using {node} after {secs}s up={} down={} reason={reason}",
            info.metadata,
            info.upload,
            info.download
        );
    } else {
        tracing::debug!(
            "[CLOSE] {} using {node} after {secs}s up={} down={} reason={reason}",
            info.metadata,
            info.upload,
            info.download
        );
    }
}
impl Core {
    /// Silence limits for TCP relays in a hosted (iOS) tunnel, whose memory
    /// limit cannot afford relays that outlive their use. The idle limit is
    /// a backstop well above push and messaging heartbeats (APNs, WeChat:
    /// minutes); a half-closed relay usually ends within seconds, and one
    /// whose other side stays silent is waiting for nothing.
    fn relay_limits(&self) -> Option<traffic::RelayLimits> {
        self.config
            .internal_host_packet_io
            .then_some(traffic::RelayLimits {
                idle: Duration::from_secs(30 * 60),
                half_closed: Duration::from_secs(30),
            })
    }
    /// Ad blocking state: whether it is on, the loaded lists and the counters
    /// (totals, most blocked domains, latest blocks).
    pub fn adblock_status(&self) -> serde_json::Value {
        let filter = self.resolver.adblock();
        let mut status = self.resolver.adblock_stats.snapshot(20);
        status["enabled"] = serde_json::json!(filter.is_some());
        status["entries"] = serde_json::json!(filter.as_ref().map_or(0, |f| f.entries()));
        status["lists"] =
            serde_json::json!(filter.as_ref().map(|f| f.lists.clone()).unwrap_or_default());
        status
    }
    /// Rewrite modules: whether they are on, each module's rules and errors,
    /// and the counters.
    pub fn rewrite_status(&self) -> serde_json::Value {
        let rewriter = self.rewriter();
        let mut status = self.rewrite_stats.snapshot();
        status["enabled"] = serde_json::json!(rewriter.is_some());
        status["rules"] = serde_json::json!(rewriter.as_ref().map_or(0, |r| r.rule_count()));
        status["rejectRules"] =
            serde_json::json!(rewriter.as_ref().map_or(0, |r| r.reject_count()));
        status["hostnames"] = serde_json::json!(
            rewriter
                .as_ref()
                .map(|r| r.hostnames.clone())
                .unwrap_or_default()
        );
        status["modules"] = serde_json::json!(
            rewriter
                .as_ref()
                .map(|r| r.modules.clone())
                .unwrap_or_default()
        );
        status["decrypting"] = serde_json::json!(self.mitm.is_active());
        status["bypassed"] = serde_json::json!(self.mitm.bypassed_module_hosts());
        status["skippedAlpn"] = serde_json::json!(self.mitm.skipped_alpn_module_hosts());
        status
    }
    /// Includes routing data, lists, modules and their dependent files.
    fn resources_incomplete(&self) -> bool {
        self.resources.read().unwrap().incomplete()
    }
    pub(crate) fn rewriter(&self) -> Option<Arc<rewrite::Rewriter>> {
        self.resources.read().unwrap().rewrite.clone()
    }
    /// Replaces the user's allowlist without restarting; validated like the
    /// configuration's `adblock.allow`.
    pub fn set_adblock_allow(&self, allow: Vec<String>) -> Result<()> {
        let mut seen: std::collections::HashSet<String> =
            self.config.adblock.allow.iter().cloned().collect();
        let mut merged = self.config.adblock.allow.clone();
        for entry in allow {
            if seen.insert(entry.clone()) {
                merged.push(entry);
            }
        }
        clyntis_config::adblock::Adblock {
            allow: merged.clone(),
            ..Default::default()
        }
        .validate()?;
        *self.adblock_allow.write().unwrap() = merged.clone();
        if let Some(filter) = self.resolver.adblock() {
            filter.set_allow(&merged);
        }
        self.bump_policy_epoch();
        Ok(())
    }
    /// Per-proxy status for the apps: kind-specific details, the last probe
    /// and the number of open connections through it.
    pub fn proxy_status(&self) -> serde_json::Map<String, serde_json::Value> {
        use serde_json::json;
        let open = self.traffic.lock().unwrap().active_chain_counts();
        let probes = self.policy.read().unwrap().probes.clone();
        let nodes = self.tailscale.lock().unwrap().clone();
        let mut out = serde_json::Map::new();
        for p in &self.config.proxies {
            let (delay, error, checked) = probes.get(&p.name).cloned().unwrap_or_default();
            let mut status = json!({
                "type": match p.kind {
                    ProxyKind::Vless => "VLESS",
                    ProxyKind::Tailscale => "Tailscale",
                    ProxyKind::Hysteria2 => "Hysteria2",
                    ProxyKind::Trojan => "Trojan",
                },
                "connections": open.get(&p.name).copied().unwrap_or(0),
                "delay": delay,
                "error": error,
                "checked": (checked != 0).then_some(checked),
            });
            match p.kind {
                ProxyKind::Vless => {
                    status["server"] = json!(format!("{}:{}", p.server, p.port));
                    status["network"] = json!(p.network);
                    status["security"] = json!(if p.reality_opts.is_some() {
                        "reality"
                    } else if p.tls {
                        "tls"
                    } else {
                        "none"
                    });
                    status["flow"] = json!((!p.flow.is_empty()).then_some(&p.flow));
                    status["udp"] = json!(p.udp);
                }
                ProxyKind::Hysteria2 => {
                    let ports = p.ports.clone().unwrap_or_else(|| p.port.to_string());
                    status["server"] = json!(format!("{}:{ports}", p.server));
                    status["network"] = json!("quic");
                    status["security"] = json!(if p.obfs.is_some() {
                        "salamander"
                    } else {
                        "tls"
                    });
                    status["udp"] = json!(p.udp);
                }
                ProxyKind::Tailscale => {
                    if let Some(node) = nodes.get(&p.name) {
                        status["tailscale"] = json!(node.status());
                    } else if !self.config.tailscale_enable {
                        status["tailscale"] = json!({
                            "state": "disabled", "error": null, "name": null, "addresses": [],
                            "home_derp": null, "endpoints": [], "peers": [],
                        });
                    }
                }
                _ => {}
            }
            out.insert(p.name.clone(), status);
        }
        out
    }
    /// IPv4 tailnet addresses of the nodes that serve ports: assigned to the
    /// TUN interface so local programs can find and announce them.
    pub fn tailnet_serve_addresses(&self) -> Vec<std::net::Ipv4Addr> {
        let mut addresses: Vec<_> = self
            .tailscale
            .lock()
            .unwrap()
            .values()
            .filter_map(clyntis_tailscale::Node::serve_address)
            .collect();
        addresses.sort();
        addresses.dedup();
        addresses
    }
    /// Records the interface holding [`Self::tailnet_serve_addresses`].
    pub fn set_tailnet_published(&self, interface: Option<&str>) {
        for node in self.tailscale.lock().unwrap().values() {
            let shown = node.serve_address().and(interface).map(str::to_owned);
            node.set_published(shown);
        }
    }
    pub fn connections(&self) -> Vec<Connection> {
        self.traffic.lock().unwrap().active_snapshots()
    }
    pub fn connection_count(&self) -> usize {
        self.traffic.lock().unwrap().active_count()
    }
    /// Last entered phase of the userspace TUN loop, for host diagnostics.
    pub fn packet_phase(&self) -> u32 {
        self.packet_phase.load(Ordering::Relaxed)
    }
    /// Number of iterations entered by the userspace TUN loop, for host diagnostics.
    pub fn packet_turns(&self) -> u64 {
        self.packet_turns.load(Ordering::Relaxed)
    }
    /// Active TUN TCP stack mode (`inactive`, `smoltcp_*`, or `system_nat_*`).
    pub fn tun_tcp_mode_name(&self) -> &'static str {
        match self.tun_tcp_mode.load(Ordering::Relaxed) {
            1 => "smoltcp_config",
            2 => "smoltcp_no_loopback",
            3 => "smoltcp_bind_failed",
            4 => "system_nat_unconfirmed",
            5 => "system_nat_confirmed",
            6 => "system_nat_fallback_smoltcp",
            _ => "inactive",
        }
    }
    pub fn traffic_details(&self, host: Option<&str>) -> TrafficDetails {
        self.traffic.lock().unwrap().details(host)
    }
    /// Cancels every proxied connection; returns how many.
    pub fn close_connections(&self) -> usize {
        self.traffic.lock().unwrap().cancel_all()
    }
    pub fn close_connection(&self, id: &str) {
        if let Some(cancel) = self.traffic.lock().unwrap().active_cancel(id) {
            cancel.cancel();
        }
    }
    fn relieve_caches(&self, include_network: bool) -> u64 {
        if let Some(rewriter) = self.rewriter() {
            rewriter.relieve_memory();
        }
        self.mitm.relieve_memory();
        self.requests.relieve_memory();
        self.scripts.relieve_memory();
        self.traffic.lock().unwrap().relieve_memory();
        if include_network {
            self.resolver.shrink_to_bytes(256 * 1024);
            clyntis_protocol::tls::clear_caches();
        }
        packet::relieve_memory();
        memory::relieve()
    }
    /// Drops reconstructible inspection caches under rising memory pressure
    /// without clearing DNS or TLS caches used by active flows.
    pub(crate) fn relieve_inspection_memory(&self) -> u64 {
        self.relieve_caches(false)
    }
    /// Drops reconstructible caches under memory pressure and returns unused
    /// allocator pages to the OS.
    pub(crate) fn relieve_memory(&self) -> u64 {
        self.relieve_caches(true)
    }
    /// Records the device network reported by the host and applies the
    /// hosts and DNS policy of the network-overrides entry for it. Hosts
    /// report it before [`Core::network_changed`].
    pub fn set_network(&self, info: clyntis_config::network::NetworkInfo) -> Result<()> {
        let active = clyntis_config::network::active_override(
            &self.config.networks,
            &self.config.network_overrides,
            &info,
        );
        let matched: Vec<String> = clyntis_config::network::matching(&self.config.networks, &info)
            .into_iter()
            .map(str::to_owned)
            .collect();
        let reported_addrs = info.addresses.clone();
        let previous = {
            let mut network = self.network.write().unwrap();
            let previous = network.1;
            *network = (info, active);
            previous
        };
        {
            let mut last = self.last_reconnected_ips.lock().unwrap();
            if last.is_none() {
                *last = Some(reported_addrs);
            }
        }
        if self.config.networks.is_empty() {
            return Ok(());
        }
        let reported = self.network.read().unwrap().0.clone();
        tracing::info!(
            networks = ?matched,
            r#override = ?active.map(|index| &self.config.network_overrides[index].network),
            r#type = reported.kind.as_deref().unwrap_or("unknown"),
            ssid = reported.ssid.as_deref().unwrap_or("unknown"),
            addresses = ?reported.addresses.iter().filter(|ip| ip.is_ipv4()).collect::<Vec<_>>(),
            gateways = ?reported.gateways,
            "[NETWORK] current network"
        );
        // Rules compiled from here on read the stored network; these are set
        // after it is stored, so neither misses the change.
        self.mark_networks(&self.policy.read().unwrap().rules);
        self.bump_policy_epoch();
        if previous != active {
            // Resources hold the GEOSITE/RULE-SET data policy keys may use.
            // The write lock orders this with resource refreshes and other
            // reports, and the override is read under it: the last applied
            // is always the current one.
            #[allow(clippy::readonly_write_lock)]
            let resources = self.resources.write().unwrap();
            let active = self.network.read().unwrap().1;
            self.resolver.configure(
                &self.config.hosts,
                active.map(|index| &self.config.network_overrides[index]),
                &resources,
            )?;
        }
        Ok(())
    }
    /// Turns every `NETWORK-NAME` condition in `rules` on or off for the
    /// current network.
    fn mark_networks(&self, rules: &[Rule]) {
        let network = self.network.read().unwrap();
        let matched = clyntis_config::network::matching(&self.config.networks, &network.0);
        for rule in rules {
            rule.matcher.networks(&mut |condition| {
                condition.set(matched.contains(&condition.name.as_str()))
            });
        }
    }
    /// The reported network, the configured networks it matches and the
    /// override in effect.
    pub fn network_status(&self) -> serde_json::Value {
        let (info, active) = self.network.read().unwrap().clone();
        serde_json::json!({
            "defined": !self.config.networks.is_empty(),
            "info": info,
            "networks": clyntis_config::network::matching(&self.config.networks, &info),
            "override": active.map(|index| &self.config.network_overrides[index].network),
        })
    }
    pub async fn network_changed(&self) {
        let current_addrs = self.network.read().unwrap().0.addresses.clone();
        let prev_addrs = self
            .last_reconnected_ips
            .lock()
            .unwrap()
            .replace(current_addrs.clone());
        let keep_ips: Vec<std::net::IpAddr> = match prev_addrs {
            Some(prev) => current_addrs
                .iter()
                .copied()
                .filter(|ip| !prev.contains(ip))
                .collect(),
            None => Vec::new(),
        };
        let cancelled = self
            .traffic
            .lock()
            .unwrap()
            .cancel_except_local_ips(&keep_ips);
        tracing::debug!(
            cancelled,
            ?keep_ips,
            "network_changed cancelled stale flows"
        );
        // Multiplexed transports outlive the cancelled connections: new
        // streams on them would stall until the dead link timed out (30 s
        // for Hysteria2, TCP keepalive for gRPC/XUDP).
        clyntis_protocol::grpc::reset_pool();
        let xudp_slots: Vec<XudpSlot> = self
            .xudp_pool
            .lock()
            .unwrap()
            .drain()
            .map(|(_, slot)| slot)
            .collect();
        for slot in xudp_slots {
            if let Ok(mut guard) = slot.try_lock() {
                guard.close_all();
            } else {
                tokio::spawn(async move {
                    slot.lock().await.close_all();
                });
            }
        }
        let slots: Vec<Hysteria2Slot> = self
            .hysteria2
            .lock()
            .unwrap()
            .drain()
            .map(|(_, slot)| slot)
            .collect();
        for slot in slots {
            // A contended slot is currently dialing on the previous path;
            // detach it from the map and close it asynchronously once unlocked
            // so new-network connections never queue behind a dead dial.
            if let Ok(mut guard) = slot.try_lock() {
                if let Some(entry) = guard.take() {
                    entry.client.close();
                }
            } else {
                tokio::spawn(async move {
                    if let Some(entry) = slot.lock().await.take() {
                        entry.client.close();
                    }
                });
            }
        }
        self.resolver.clear_cache();
        self.network_epoch
            .send_modify(|epoch| *epoch = epoch.wrapping_add(1));
        self.bump_policy_epoch();
        let nodes: Vec<clyntis_tailscale::Node> =
            self.tailscale.lock().unwrap().values().cloned().collect();
        for node in nodes {
            node.network_changed();
        }
    }
    /// Clears idle/stale DNS and proxy connection pools after the device wakes
    /// from sleep without closing active connections (such as background audio
    /// TCP streams).
    pub async fn wake_idle_pools(&self) {
        self.resolver.clear_idle_pools();
        self.evict_idle_hysteria2_within(Duration::ZERO);
        // Drop pooled references so new UDP/gRPC streams dial fresh sockets
        // without terminating any live sessions still holding their transport.
        self.xudp_pool.lock().unwrap().clear();
        clyntis_protocol::grpc::reset_pool();
    }
    pub async fn probe(&self, name: &str, url: &str, timeout: Duration) -> Result<u64> {
        let result = self.probe_once(name, url, timeout).await;
        let at = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let entry = match &result {
            Ok(delay) => (Some(*delay), None, at),
            Err(error) => (None, Some(format!("{error:#}")), at),
        };
        self.policy
            .write()
            .unwrap()
            .probes
            .insert(name.into(), entry);
        result
    }
    async fn probe_once(&self, name: &str, url: &str, timeout: Duration) -> Result<u64> {
        let start = Instant::now();
        let mut measured = start;
        let operation = async {
            let uri: http::Uri = url.parse()?;
            let secure = uri.scheme_str() == Some("https");
            ensure!(
                secure || uri.scheme_str() == Some("http"),
                "test URL must use HTTP(S)"
            );
            let target = Target::from_uri(&uri, if secure { 443 } else { 80 })?;
            let (stream, _) = self.dial(&target, Some(name)).await?;
            let mut stream: BoxStream = if secure {
                clyntis_protocol::tls::SecureConnector::new(self.clock.clone())
                    .connect(
                        stream,
                        &clyntis_protocol::tls::TlsConnectConfig {
                            server_name: target.host.clone(),
                            alpn: vec!["http/1.1".into()],
                            verify_cert: true,
                            fingerprint: clyntis_protocol::tls::TlsFingerprint::Native,
                            reality: None,
                        },
                    )
                    .await?
            } else {
                stream
            };
            if self.config.unified_delay {
                measured = Instant::now();
            }
            let path = uri.path_and_query().map(|p| p.as_str()).unwrap_or("/");
            stream
                .write_all(
                    format!("GET {path} HTTP/1.1\r\nHost: {target}\r\nConnection: close\r\n\r\n")
                        .as_bytes(),
                )
                .await?;
            let mut byte = [0; 12];
            tokio::io::AsyncReadExt::read_exact(&mut stream, &mut byte).await?;
            ensure!(&byte[..5] == b"HTTP/", "invalid health response");
            Ok::<_, anyhow::Error>(())
        };
        tokio::select! {
            biased;
            _ = self.stop.cancelled() => bail!("core stopped"),
            result = tokio::time::timeout(timeout, operation) => result??,
        }
        let elapsed = measured.elapsed().as_millis() as u64;
        self.policy
            .write()
            .unwrap()
            .delay
            .insert(name.into(), elapsed);
        Ok(elapsed)
    }
}
thread_local! {
    static UDP_RECV_SCRATCH: std::cell::RefCell<Vec<u8>> = const { std::cell::RefCell::new(Vec::new()) };
}
fn try_recv_datagram(
    socket: &tokio::net::UdpSocket,
    target: &Target,
) -> std::io::Result<(Target, Vec<u8>)> {
    UDP_RECV_SCRATCH.with(|cell| {
        let mut buf = cell.borrow_mut();
        if buf.len() < 65535 {
            buf.resize(65535, 0);
        }
        let n = socket.try_recv(&mut buf)?;
        Ok((target.clone(), buf[..n].to_vec()))
    })
}
struct DirectUdp {
    socket: tokio::net::UdpSocket,
    target: Target,
}
#[async_trait]
impl Datagram for DirectUdp {
    async fn send(&self, target: &Target, bytes: &[u8]) -> Result<()> {
        ensure!(target == &self.target, "UDP target changed");
        self.socket.send(bytes).await?;
        Ok(())
    }
    async fn recv(&self) -> Result<(Target, Vec<u8>)> {
        // Copy out exactly the datagram: a truncated 64 KiB Vec keeps its full
        // capacity while queued for the TUN, which multiplied memory under
        // QUIC-heavy direct traffic. Reusing a thread-local scratch buffer avoids
        // per-packet and per-session 64 KiB allocations as well as a 64 KiB
        // stack frame on iOS NE threads.
        loop {
            self.socket.readable().await?;
            match try_recv_datagram(&self.socket, &self.target) {
                Ok(datagram) => return Ok(datagram),
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => continue,
                Err(error) => return Err(error.into()),
            }
        }
    }
}

#[cfg(test)]
mod pool_lifecycle_tests {
    use super::*;

    #[tokio::test]
    async fn network_changed_closes_and_clears_pooled_xudp_multiplexers() {
        let core = Core::new(Config::default(), Arc::new(clyntis_platform::DefaultHooks)).unwrap();
        let (local, _peer) = tokio::io::duplex(4096);
        let mux = clyntis_protocol::xudp::Multiplexer::new(Box::new(local));
        let target = Target::new("1.1.1.1", 53).unwrap();
        let session = mux.session(target.clone(), None).unwrap();
        {
            let slot = core
                .xudp_pool
                .lock()
                .unwrap()
                .entry("vless-node".into())
                .or_default()
                .clone();
            slot.lock().await.insert(&mux);
        }
        assert!(mux.is_alive());

        core.network_changed().await;

        assert!(core.xudp_pool.lock().unwrap().is_empty());
        assert!(!mux.is_alive());
        assert!(session.send(&target, b"after-change").await.is_err());
        assert!(session.recv().await.is_err());
    }

    #[tokio::test]
    async fn wake_idle_pools_preserves_active_connections_and_live_xudp_sessions() {
        let core = Core::new(Config::default(), Arc::new(clyntis_platform::DefaultHooks)).unwrap();
        core.resolver.seed_test_cache_entry();

        let target = Target::new("music.example", 443).unwrap();
        let tracker =
            traffic::Tracker::new(core.clone(), target, Routed::from("DIRECT"), "tcp").unwrap();
        let cancel = tracker.cancel();

        let (local, _peer) = tokio::io::duplex(4096);
        let mux = clyntis_protocol::xudp::Multiplexer::new(Box::new(local));
        {
            let slot = core
                .xudp_pool
                .lock()
                .unwrap()
                .entry("vless-node".into())
                .or_default()
                .clone();
            slot.lock().await.insert(&mux);
        }

        core.wake_idle_pools().await;

        // Active TCP connections and DNS cache survive wake; xudp_pool is cleared
        // without closing live multiplexers still owned by active sessions.
        assert!(!cancel.is_cancelled());
        assert_eq!(core.connection_count(), 1);
        assert_eq!(core.resolver.cache_entry_count(), 1);
        assert!(core.xudp_pool.lock().unwrap().is_empty());
        assert!(mux.is_alive());
        drop(tracker);
    }

    #[tokio::test]
    async fn network_changed_preserves_connections_on_new_local_ip_and_cancels_old_ones() {
        let core = Core::new(Config::default(), Arc::new(clyntis_platform::DefaultHooks)).unwrap();
        let wifi_ip: std::net::IpAddr = "172.16.18.205".parse().unwrap();
        let cell_ip: std::net::IpAddr = "100.88.198.164".parse().unwrap();

        core.set_network(clyntis_config::network::NetworkInfo {
            kind: Some("wifi".into()),
            addresses: vec![wifi_ip],
            ..Default::default()
        })
        .unwrap();

        let target = Target::new("audiopay.cos.tx.xmcdn.com", 443).unwrap();
        let old_tracker = traffic::Tracker::new(
            core.clone(),
            target.clone(),
            Routed::from("DIRECT").with_local_ip(Some(wifi_ip)),
            "tcp",
        )
        .unwrap();
        let new_tracker = traffic::Tracker::new(
            core.clone(),
            target.clone(),
            Routed::from("DIRECT").with_local_ip(Some(cell_ip)),
            "tcp",
        )
        .unwrap();
        let mux_tracker =
            traffic::Tracker::new(core.clone(), target.clone(), Routed::from("Proxy"), "tcp")
                .unwrap();

        // Switch Wi-Fi -> 5G: flows already bound to the new 5G IP survive.
        core.set_network(clyntis_config::network::NetworkInfo {
            kind: Some("cellular".into()),
            addresses: vec![cell_ip],
            ..Default::default()
        })
        .unwrap();
        core.network_changed().await;

        assert!(old_tracker.cancel().is_cancelled());
        assert!(mux_tracker.cancel().is_cancelled());
        assert!(!new_tracker.cancel().is_cancelled());
        drop(old_tracker);
        drop(mux_tracker);

        // Subsequent reconnect with no new IP (e.g. Wi-Fi A -> Wi-Fi B with
        // identical IP or manual reconnect) cancels remaining flows.
        core.set_network(clyntis_config::network::NetworkInfo {
            kind: Some("cellular".into()),
            addresses: vec![cell_ip],
            ..Default::default()
        })
        .unwrap();
        core.network_changed().await;
        assert!(new_tracker.cancel().is_cancelled());
        drop(new_tracker);

        // Unsatisfied (empty addresses) -> 5G (new cell IP) also preserves new-IP flows.
        core.set_network(clyntis_config::network::NetworkInfo::default())
            .unwrap();
        core.network_changed().await;
        let recovered_tracker = traffic::Tracker::new(
            core.clone(),
            target,
            Routed::from("DIRECT").with_local_ip(Some(cell_ip)),
            "tcp",
        )
        .unwrap();
        core.set_network(clyntis_config::network::NetworkInfo {
            kind: Some("cellular".into()),
            addresses: vec![cell_ip],
            ..Default::default()
        })
        .unwrap();
        core.network_changed().await;
        assert!(!recovered_tracker.cancel().is_cancelled());
        drop(recovered_tracker);
    }

    #[tokio::test]
    async fn network_changed_does_not_block_on_contended_xudp_or_hysteria2_slot() {
        let core = Core::new(Config::default(), Arc::new(clyntis_platform::DefaultHooks)).unwrap();
        let (local, _peer) = tokio::io::duplex(4096);
        let mux = clyntis_protocol::xudp::Multiplexer::new(Box::new(local));
        let xudp_slot = core
            .xudp_pool
            .lock()
            .unwrap()
            .entry("vless-node".into())
            .or_default()
            .clone();
        {
            xudp_slot.lock().await.insert(&mux);
        }
        let hy2_slot = core
            .hysteria2
            .lock()
            .unwrap()
            .entry("hy2-node".into())
            .or_default()
            .clone();

        let xudp_guard = xudp_slot.lock().await;
        let hy2_guard = hy2_slot.lock().await;

        tokio::time::timeout(Duration::from_millis(200), core.network_changed())
            .await
            .expect("network_changed must not block on contended mux slots");
        assert!(core.xudp_pool.lock().unwrap().is_empty());
        assert!(core.hysteria2.lock().unwrap().is_empty());

        drop(hy2_guard);
        drop(xudp_guard);
        for _ in 0..20 {
            if !mux.is_alive() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(!mux.is_alive());
    }

    #[tokio::test]
    async fn relay_io_cancel_resets_peer_tcp_stream_with_rst() {
        use tokio::io::AsyncReadExt;

        let core = Core::new(Config::default(), Arc::new(clyntis_platform::DefaultHooks)).unwrap();
        let inbound_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let inbound_addr = inbound_listener.local_addr().unwrap();
        let upstream_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream_listener.local_addr().unwrap();

        let mut client = tokio::net::TcpStream::connect(inbound_addr).await.unwrap();
        let (inbound_server, _) = inbound_listener.accept().await.unwrap();
        let outbound = tokio::net::TcpStream::connect(upstream_addr).await.unwrap();
        let (mut upstream_server, _) = upstream_listener.accept().await.unwrap();

        let relay = {
            let core = core.clone();
            tokio::spawn(async move {
                core.relay_io(
                    inbound_server,
                    Target::new("audio.test", 443).unwrap(),
                    Box::new(outbound),
                    Routed::from("DIRECT"),
                )
                .await
            })
        };

        client.write_all(b"GET").await.unwrap();
        let mut req = [0u8; 3];
        upstream_server.read_exact(&mut req).await.unwrap();
        assert_eq!(&req, b"GET");

        upstream_server.write_all(b"OK").await.unwrap();
        let mut resp = [0u8; 2];
        client.read_exact(&mut resp).await.unwrap();
        assert_eq!(&resp, b"OK");

        assert_eq!(core.close_connections(), 1);
        let relay_res = tokio::time::timeout(Duration::from_secs(2), relay)
            .await
            .unwrap()
            .unwrap();
        assert!(
            relay_res.unwrap_err().downcast_ref::<Cancelled>().is_some(),
            "cancelled relay_io should return Cancelled"
        );

        let mut buf = [0u8; 16];
        let read_res = tokio::time::timeout(Duration::from_secs(2), client.read(&mut buf))
            .await
            .unwrap();
        assert!(
            matches!(
                read_res,
                Err(ref err)
                    if matches!(
                        err.kind(),
                        std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::BrokenPipe
                    )
            ),
            "expected TCP RST error on peer stream, got {read_res:?}"
        );
    }

    #[tokio::test]
    async fn rebind_udp_avoiding_port_skips_matching_tun_port_and_leaves_others() {
        assert_eq!(
            parse_tun_source_port(Some("tun:10.0.0.2:54321")),
            Some(54321)
        );
        assert_eq!(
            parse_tun_source_port(Some("tun:[fd00::2]:54321")),
            Some(54321)
        );
        assert_eq!(
            parse_tun_source_port(Some("tun:fd00::2:54321")),
            Some(54321)
        );
        assert_eq!(parse_tun_source_port(Some("socks:127.0.0.1:54321")), None);
        assert_eq!(parse_tun_source_port(Some("tun:not-an-ip:54321")), None);
        assert_eq!(parse_tun_source_port(None), None);

        for bind_str in ["0.0.0.0:0", "[::]:0"] {
            let bind: SocketAddr = bind_str.parse().unwrap();
            let first = match tokio::net::UdpSocket::bind(bind).await {
                Ok(sock) => sock,
                Err(err)
                    if bind.is_ipv6()
                        && matches!(
                            err.kind(),
                            std::io::ErrorKind::AddrNotAvailable | std::io::ErrorKind::Unsupported
                        ) =>
                {
                    continue;
                }
                Err(err) => panic!("bind {bind}: {err}"),
            };
            let first_port = first.local_addr().unwrap().port();
            let rebound = rebind_udp_avoiding_port(first, bind, Some(first_port), || {
                let std_sock = std::net::UdpSocket::bind(bind)?;
                std_sock.set_nonblocking(true)?;
                Ok(tokio::net::UdpSocket::from_std(std_sock)?)
            })
            .unwrap();
            assert_ne!(rebound.local_addr().unwrap().port(), first_port);

            let kept = rebind_udp_avoiding_port(rebound, bind, Some(0), || {
                bail!("should not rebind when avoid_port is 0")
            })
            .unwrap();
            let kept_port = kept.local_addr().unwrap().port();
            let _kept = rebind_udp_avoiding_port(kept, bind, Some(kept_port ^ 1), || {
                bail!("should not rebind when ports differ")
            })
            .unwrap();
        }

        let loopback_bind: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let loopback = tokio::net::UdpSocket::bind(loopback_bind).await.unwrap();
        let loopback_port = loopback.local_addr().unwrap().port();
        let same = rebind_udp_avoiding_port(loopback, loopback_bind, Some(loopback_port), || {
            bail!("should not rebind non-wildcard bind address")
        })
        .unwrap();
        assert_eq!(same.local_addr().unwrap().port(), loopback_port);
    }
}

fn parse_tun_source_port(source: Option<&str>) -> Option<u16> {
    let endpoint = source?.strip_prefix("tun:")?;
    endpoint
        .parse::<SocketAddr>()
        .ok()
        .map(|addr| addr.port())
        .or_else(|| {
            // `smoltcp`'s `IpEndpoint::Display` formats IPv6 without brackets (`fd00::2:54321`).
            let (host, port) = endpoint.rsplit_once(':')?;
            host.parse::<std::net::IpAddr>().ok()?;
            port.parse::<u16>().ok()
        })
}

/// Rebinds a wildcard UDP socket once when it landed on `avoid_port`, keeping
/// `first` open during the retry so the kernel assigns a different ephemeral
/// port and late TUN replies cannot loop back after the app socket closes.
#[cfg(any(target_os = "macos", target_os = "ios", test))]
fn rebind_udp_avoiding_port<F>(
    first: tokio::net::UdpSocket,
    bind: SocketAddr,
    avoid_port: Option<u16>,
    rebind: F,
) -> Result<tokio::net::UdpSocket>
where
    F: FnOnce() -> Result<tokio::net::UdpSocket>,
{
    let Some(avoid) = avoid_port.filter(|&port| port != 0) else {
        return Ok(first);
    };
    if !bind.ip().is_unspecified() || bind.port() != 0 {
        return Ok(first);
    }
    if !first.local_addr().is_ok_and(|addr| addr.port() == avoid) {
        return Ok(first);
    }
    let next = rebind()?;
    drop(first);
    Ok(next)
}
