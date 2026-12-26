//! The node: logs in, follows the network map, opens TCP connections to
//! tailnet addresses and MagicDNS names, and forwards its `serve` ports to
//! services on this device.
use crate::{
    Dialer,
    control::{self, Control, ServerUrl},
    http1,
    key::{NodeKey, Private, State},
    magic::{self, Peer, Routes},
    netstack,
    tailcfg::{
        self, CAPABILITY_VERSION, DerpMap, Hostinfo, MapRequest, MapResponse, NetInfo,
        RegisterAuth, RegisterRequest,
    },
};
use anyhow::{Context, Result, bail, ensure};
use clyntis_protocol::{BoxStream, Datagram, Target};
use ipnet::IpNet;
use std::{
    collections::BTreeMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::PathBuf,
    sync::{Arc, Mutex, atomic::Ordering},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::{mpsc, watch},
};
use tokio_util::sync::CancellationToken;

/// Watchdog timeout for the control map-poll stream: the server sends
/// `KeepAlive` roughly every 60 s, so 150 s of silence indicates a dead link.
const MAP_WATCHDOG_TIMEOUT: Duration = Duration::from_secs(150);
const DNS_UDP_TIMEOUT: Duration = Duration::from_millis(2500);
const DNS_TCP_TIMEOUT: Duration = Duration::from_secs(3);
const PING_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
const QUAD100_V4: Ipv4Addr = Ipv4Addr::new(100, 100, 100, 100);
const QUAD100_V6: Ipv6Addr = Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 0x53);

/// The `type: tailscale` proxy options (mihomo's field names).
#[derive(Clone, Debug)]
pub struct Options {
    pub name: String,
    pub auth_key: Option<String>,
    pub hostname: String,
    pub control_url: String,
    pub state_path: PathBuf,
    pub ephemeral: bool,
    pub accept_routes: bool,
    pub exit_node: Option<String>,
    pub os: String,
    pub serve: Vec<ServeRule>,
    /// Whether to bind a direct physical UDP socket for STUN/Disco/WireGuard.
    /// Disabled when `dialer-proxy` is configured so UDP does not bypass it.
    pub direct_udp: bool,
}

/// A TCP port on this node's tailnet address forwarded to `to` on this device.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct ServeRule {
    pub port: u16,
    pub to: SocketAddr,
    /// MagicDNS names or tailnet addresses; `None`: every peer.
    pub allow: Option<Vec<String>>,
}

#[derive(Default)]
struct NetMap {
    me: Option<tailcfg::Node>,
    peers: BTreeMap<i64, tailcfg::Node>,
    derp: DerpMap,
    domain: String,
    dns_config: Option<tailcfg::DnsConfig>,
    packet_filter_set: bool,
    packet_filters: BTreeMap<String, Vec<tailcfg::FilterRule>>,
}
impl NetMap {
    fn apply(&mut self, map: MapResponse) {
        if let Some(node) = map.node {
            self.me = Some(node);
        }
        if let Some(derp) = map.derp_map {
            self.derp = derp;
        }
        if !map.domain.is_empty() {
            self.domain = map.domain;
        }
        if let Some(dns_config) = map.dns_config {
            self.dns_config = Some(dns_config);
        }
        if let Some(rules) = map.packet_filter {
            self.packet_filter_set = true;
            self.packet_filters.insert("base".into(), rules);
        }
        if let Some(filters) = map.packet_filters {
            self.packet_filter_set = true;
            if filters.get("*") == Some(&None) {
                self.packet_filters.clear();
            }
            for (name, rules) in filters {
                if name == "*" {
                    continue;
                }
                match rules {
                    Some(rules) => {
                        self.packet_filters.insert(name, rules);
                    }
                    None => {
                        self.packet_filters.remove(&name);
                    }
                }
            }
        }
        // Treat empty `Peers: []` as unchanged (delta updates from Headscale
        // and custom control servers often serialize an empty slice), and
        // ignore `PeersChanged`/`PeersRemoved` when a full `Peers` list is
        // non-empty.
        if let Some(peers) = map.peers.filter(|p| !p.is_empty()) {
            self.peers = peers.into_iter().map(|p| (p.id, p)).collect();
        } else {
            for peer in map.peers_changed {
                self.peers.insert(peer.id, peer);
            }
            for id in map.peers_removed {
                self.peers.remove(&id);
            }
        }
        for patch in map.peers_changed_patch {
            if let Some(peer) = self.peers.get_mut(&patch.node_id) {
                if patch.derp_region != 0 {
                    peer.home_derp = patch.derp_region;
                }
                if let Some(key) = patch.key {
                    peer.key = key;
                }
                if let Some(key) = patch.disco_key {
                    peer.disco_key = key;
                }
                if patch.online.is_some() {
                    peer.online = patch.online;
                }
                // Empty `Endpoints: []` in a delta patch means unchanged.
                if let Some(endpoints) = patch.endpoints.filter(|e| !e.is_empty()) {
                    peer.endpoints = endpoints;
                }
            }
        }
        for (id, online) in map.online_change {
            if let Some(peer) = id.parse().ok().and_then(|id: i64| self.peers.get_mut(&id)) {
                peer.online = Some(online);
            }
        }
    }

    fn find(&self, name: &str) -> Option<&tailcfg::Node> {
        let name = name.trim_end_matches('.').to_ascii_lowercase();
        self.peers.values().chain(self.me.iter()).find(|node| {
            let fqdn = node.fqdn().to_ascii_lowercase();
            fqdn == name
                || fqdn.split('.').next() == Some(name.as_str())
                || (!node.computed_name.is_empty()
                    && node.computed_name.eq_ignore_ascii_case(&name))
        })
    }

    /// Resolves all tailnet IPv4 (A) and IPv6 (AAAA) addresses for `name`,
    /// checking MagicDNS peers, `DNSConfig.ExtraRecords`, and search `Domains`.
    /// IPv4 addresses are ordered before IPv6 addresses.
    fn resolve_all(&self, name: &str) -> Vec<IpAddr> {
        let query = name.trim().trim_end_matches('.').to_ascii_lowercase();
        if query.is_empty() {
            return Vec::new();
        }
        let mut candidates = vec![query.clone()];
        if !query.contains('.') {
            if let Some(dns) = &self.dns_config {
                for domain in &dns.domains {
                    let suffix = domain.trim().trim_end_matches('.').to_ascii_lowercase();
                    if !suffix.is_empty() {
                        let fqdn = format!("{query}.{suffix}");
                        if !candidates.contains(&fqdn) {
                            candidates.push(fqdn);
                        }
                    }
                }
            }
            let suffix = self
                .domain
                .trim()
                .trim_end_matches('.')
                .to_ascii_lowercase();
            if !suffix.is_empty() {
                let fqdn = format!("{query}.{suffix}");
                if !candidates.contains(&fqdn) {
                    candidates.push(fqdn);
                }
            }
        }
        let mut v4 = Vec::new();
        let mut v6 = Vec::new();
        let mut push_ip = |ip: IpAddr| match ip {
            IpAddr::V4(_) => {
                if !v4.contains(&ip) {
                    v4.push(ip);
                }
            }
            IpAddr::V6(_) => {
                if !v6.contains(&ip) {
                    v6.push(ip);
                }
            }
        };
        for candidate in &candidates {
            if let Some(node) = self.find(candidate) {
                for net in &node.addresses {
                    push_ip(net.addr());
                }
            }
            if let Some(dns) = &self.dns_config {
                for record in &dns.extra_records {
                    let rec_name = record.name.trim().trim_end_matches('.');
                    if !rec_name.eq_ignore_ascii_case(candidate) {
                        continue;
                    }
                    let Ok(ip) = record.value.trim().parse::<IpAddr>() else {
                        continue;
                    };
                    let kind = record.record_type.trim();
                    let matches_type = kind.is_empty()
                        || (kind.eq_ignore_ascii_case("A") && ip.is_ipv4())
                        || (kind.eq_ignore_ascii_case("AAAA") && ip.is_ipv6());
                    if matches_type {
                        push_ip(ip);
                    }
                }
            }
        }
        v4.extend(v6);
        v4
    }

    fn local_families(&self) -> (bool, bool) {
        let Some(me) = &self.me else {
            return (true, false);
        };
        let has_v4 = me.addresses.iter().any(|n| n.addr().is_ipv4());
        let has_v6 = me.addresses.iter().any(|n| n.addr().is_ipv6());
        (has_v4, has_v6)
    }

    /// Selects routed DNS servers (over the tailnet netstack) for `host`:
    /// 1. Longest-suffix matching Split DNS route from `DNSConfig.Routes`.
    /// 2. Routed `DNSConfig.Resolvers` / `Nameservers` / `FallbackResolvers`.
    /// 3. When `exit_node_active`, public resolvers (`1.1.1.1`, `8.8.8.8`,
    ///    `2606:4700:4700::1111`) routed through the exit node so DNS never
    ///    leaks to the local host resolver.
    fn dns_servers_for(
        &self,
        host: &str,
        exit_node_active: bool,
        routes: &Routes,
    ) -> Vec<SocketAddr> {
        let (has_v4, has_v6) = self.local_families();
        let family_ok = |ip: IpAddr| match ip {
            IpAddr::V4(_) => has_v4,
            IpAddr::V6(_) => has_v6,
        };
        let is_routed = |addr: SocketAddr| {
            let ip = addr.ip();
            ip != IpAddr::V4(QUAD100_V4)
                && ip != IpAddr::V6(QUAD100_V6)
                && family_ok(ip)
                && routes.lookup(ip).is_some()
        };
        let query = host.trim().trim_end_matches('.').to_ascii_lowercase();
        let mut servers = Vec::new();
        let push_unique = |servers: &mut Vec<SocketAddr>, addr: SocketAddr| {
            if is_routed(addr) && !servers.contains(&addr) {
                servers.push(addr);
            }
        };

        if let Some(dns) = &self.dns_config {
            // 1. Split DNS routes (longest matching domain suffix wins).
            let mut best_match: Option<(usize, &Vec<tailcfg::DnsResolver>)> = None;
            for (domain, resolvers) in &dns.routes {
                let suffix = domain.trim().trim_end_matches('.').to_ascii_lowercase();
                if suffix.is_empty() || resolvers.is_empty() {
                    continue;
                }
                let matched = query == suffix
                    || (query.len() > suffix.len()
                        && query.ends_with(&suffix)
                        && query.as_bytes()[query.len() - suffix.len() - 1] == b'.');
                if matched && best_match.is_none_or(|(len, _)| suffix.len() > len) {
                    best_match = Some((suffix.len(), resolvers));
                }
            }
            if let Some((_, resolvers)) = best_match {
                for resolver in resolvers {
                    if let Some(addr) = parse_resolver_addr(&resolver.addr) {
                        push_unique(&mut servers, addr);
                    }
                }
                if !servers.is_empty() {
                    return servers;
                }
            }

            // 2. Global DNSConfig resolvers / legacy nameservers / fallbacks.
            for resolver in dns.resolvers.iter().chain(dns.fallback_resolvers.iter()) {
                if let Some(addr) = parse_resolver_addr(&resolver.addr) {
                    push_unique(&mut servers, addr);
                }
            }
            for &ip in &dns.nameservers {
                push_unique(&mut servers, SocketAddr::new(ip, 53));
            }
        }

        // 3. Exit node fallback: tunnel public DNS over the exit node netstack.
        if exit_node_active {
            for addr in [
                SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53),
                SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 53),
                SocketAddr::new(
                    IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111)),
                    53,
                ),
            ] {
                push_unique(&mut servers, addr);
            }
        }
        servers
    }

    /// Who may reach each `serve` port: `allow` names resolved against the
    /// current map (unknown names admit nobody until they appear).
    fn gate(&self, serve: &[ServeRule]) -> netstack::Gate {
        let ports = serve
            .iter()
            .map(|rule| {
                let allowed = rule.allow.as_ref().map(|allow| {
                    let mut addresses: Vec<IpAddr> = allow
                        .iter()
                        .flat_map(|entry| match entry.trim().parse::<IpAddr>() {
                            Ok(ip) => vec![ip],
                            Err(_) => self
                                .find(entry.trim())
                                .map(|node| node.addresses.iter().map(IpNet::addr).collect())
                                .unwrap_or_default(),
                        })
                        .collect();
                    addresses.sort();
                    addresses.dedup();
                    addresses
                });
                (rule.port, allowed)
            })
            .collect();
        let packet_filter = self
            .packet_filter_set
            .then(|| netstack::PacketFilter::compile(self.packet_filters.values().flatten()));
        netstack::Gate {
            ports,
            packet_filter,
        }
    }

    /// The short MagicDNS name of the node with tailnet address `ip`.
    fn name_of(&self, ip: IpAddr) -> Option<String> {
        self.peers
            .values()
            .find(|node| node.addresses.iter().any(|a| a.addr() == ip))
            .map(|node| node.fqdn().split('.').next().unwrap_or_default().to_owned())
    }

    fn routes(&self, options: &Options, home: u32) -> Routes {
        let exit = options.exit_node.as_deref().and_then(|wanted| {
            let ip: Option<IpAddr> = wanted.parse().ok();
            self.peers.values().find(|peer| match ip {
                Some(ip) => peer.addresses.iter().any(|a| a.addr() == ip),
                None => self.find(wanted).is_some_and(|found| found.id == peer.id),
            })
        });
        let mut entries = Vec::new();
        let mut peers = std::collections::HashMap::new();
        for node in self.peers.values() {
            if node.key.is_zero() || node.expired {
                continue;
            }
            let peer = Peer {
                key: node.key,
                region: node.derp_region(),
                disco: node.disco_key,
                endpoints: node
                    .endpoints
                    .iter()
                    .filter_map(|e| e.parse().ok())
                    .collect(),
            };
            peers.insert(node.key, peer.clone());
            let mut seen = Vec::new();
            for net in node.allowed().iter().chain(node.primary_routes.iter()) {
                if seen.contains(net) {
                    continue;
                }
                seen.push(*net);
                let own = node.addresses.contains(net);
                let default = net.prefix_len() == 0;
                let exit_route = default && exit.is_some_and(|e| e.id == node.id);
                if own || exit_route || (!default && options.accept_routes) {
                    let primary = node.primary_routes.contains(net);
                    let online = node.online == Some(true);
                    entries.push((*net, own, primary, online, peer.clone()));
                }
            }
        }
        // Longest prefix wins; then peer's own IP, primary HA router, online peer.
        entries.sort_by_key(|(net, own, primary, online, _)| {
            (
                std::cmp::Reverse(net.prefix_len()),
                !*own,
                !*primary,
                !*online,
            )
        });
        let table = entries
            .into_iter()
            .map(|(net, _, _, _, peer)| (net, peer))
            .collect();
        let local_ips = self
            .me
            .iter()
            .flat_map(|me| me.addresses.iter().map(IpNet::addr))
            .collect();
        Routes {
            table,
            peers,
            local_ips,
            derp: self.derp.clone(),
            home,
        }
    }

    fn diagnose_unrouted(&self, ip: IpAddr, options: &Options) -> String {
        let peer_name = |node: &tailcfg::Node| {
            let short = node.fqdn().split('.').next().unwrap_or_default();
            if short.is_empty() {
                node.id.to_string()
            } else {
                short.to_owned()
            }
        };
        if !options.accept_routes {
            for node in self.peers.values() {
                if node.key.is_zero() || node.expired {
                    continue;
                }
                if let Some(net) = node
                    .allowed()
                    .iter()
                    .chain(node.primary_routes.iter())
                    .find(|net| {
                        net.prefix_len() != 0 && !node.addresses.contains(net) && net.contains(&ip)
                    })
                {
                    return format!(
                        "{ip} matches subnet route {net} on peer {}, but accept-routes is disabled",
                        peer_name(node)
                    );
                }
            }
        }
        for node in self.peers.values() {
            if node.key.is_zero() || node.expired {
                continue;
            }
            if let Some(net) = node
                .advertised_routable_ips()
                .into_iter()
                .find(|net| net.prefix_len() != 0 && net.contains(&ip))
            {
                return format!(
                    "{ip} matches unapproved subnet route {net} advertised by peer {}; approve it in the Tailscale admin console",
                    peer_name(node)
                );
            }
        }
        for node in self.peers.values() {
            if !node.expired {
                continue;
            }
            if let Some(net) = node
                .allowed()
                .iter()
                .chain(node.primary_routes.iter())
                .find(|net| net.contains(&ip))
            {
                return format!(
                    "{ip} matches route {net} on expired peer {}; re-authenticate that peer",
                    peer_name(node)
                );
            }
        }
        format!("{ip} is not routed by this tailnet (no peer, subnet route or exit node)")
    }
}

struct Inner {
    options: Options,
    dialer: Arc<dyn Dialer>,
    netmap: Mutex<NetMap>,
    routes: watch::Sender<Routes>,
    ready: watch::Sender<Option<String>>,
    stack: netstack::Handle,
    node_key: watch::Sender<Private>,
    disco: Private,
    endpoints: watch::Receiver<magic::Endpoints>,
    paths: magic::Paths,
    network: watch::Sender<u64>,
    home_unhealthy: watch::Receiver<u64>,
    /// "connecting", "running" or "error", with the last error.
    lifecycle: Mutex<(&'static str, Option<String>)>,
    gate: watch::Sender<netstack::Gate>,
    serve_stats: Arc<netstack::ServeStats>,
    /// The interface showing this node's address to local programs.
    published: Mutex<Option<String>>,
}

/// A snapshot for status displays.
#[derive(serde::Serialize, Debug)]
pub struct Status {
    pub state: &'static str,
    pub error: Option<String>,
    /// This node's MagicDNS name and tailnet addresses.
    pub name: Option<String>,
    pub addresses: Vec<String>,
    pub home_derp: Option<String>,
    /// Our UDP candidates for direct paths.
    pub endpoints: Vec<String>,
    pub peers: Vec<PeerStatus>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub serve: Option<ServeStatus>,
}
/// Inbound `serve` forwarding.
#[derive(serde::Serialize, Debug)]
pub struct ServeStatus {
    pub rules: Vec<ServeRule>,
    /// Connections open now, accepted in total, and attempts refused by `allow`.
    pub active: usize,
    pub accepted: u64,
    pub denied: u64,
    /// Where this node's tailnet address is assigned for local programs.
    pub interface: Option<String>,
}
#[derive(serde::Serialize, Debug)]
pub struct PeerStatus {
    pub name: String,
    pub address: Option<String>,
    pub os: Option<String>,
    pub online: Option<bool>,
    /// "direct", "derp" (relayed) or "idle" (no recent traffic).
    pub path: &'static str,
    pub direct: Option<String>,
    pub rtt_ms: Option<u64>,
    pub derp: Option<String>,
    pub exit_node: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub routes: Vec<String>,
}

/// A running Tailscale node. Dropping the last handle does not stop it;
/// cancel the token passed to [`Node::start`].
#[derive(Clone)]
pub struct Node {
    inner: Arc<Inner>,
}

impl Node {
    pub fn start(
        options: Options,
        dialer: Arc<dyn Dialer>,
        stop: CancellationToken,
    ) -> Result<Self> {
        ServerUrl::parse(&options.control_url)?;
        let state = State::load_or_create(&options.state_path)?;
        let (routes, routes_rx) = watch::channel(Routes::default());
        let (ready, _) = watch::channel(None);
        let (commands, commands_rx) = mpsc::channel(64);
        let compact = cfg!(target_os = "ios") || options.os.eq_ignore_ascii_case("ios");
        let channel_cap = if compact { 256 } else { 1024 };
        let (to_router, from_stack) = mpsc::channel(channel_cap);
        let (to_stack, from_router) = mpsc::channel(channel_cap);
        let (open, open_rx) = watch::channel(Vec::new());
        let (gate, gate_rx) = watch::channel(netstack::Gate::default());
        let (accepted, accepted_rx) = mpsc::channel(64);
        let serve_stats = Arc::new(netstack::ServeStats::default());
        tokio::spawn(netstack::run_with_compact(
            commands_rx,
            from_router,
            to_router,
            open,
            netstack::Inbound {
                gate: gate_rx,
                accepted,
                stats: serve_stats.clone(),
            },
            stop.clone(),
            compact,
        ));
        // One disco key for the node's lifetime: peers learn it from the map.
        let disco = Private::generate();
        let (node_key, node_key_rx) = watch::channel(state.node.clone());
        let (endpoints, endpoints_rx) = watch::channel(Vec::new());
        let paths = magic::Paths::default();
        let (network, network_rx) = watch::channel(0u64);
        let (home_unhealthy, home_unhealthy_rx) = watch::channel(0u64);
        let direct_udp = options.direct_udp;
        tokio::spawn(magic::run(
            node_key_rx,
            disco.clone(),
            dialer.clone(),
            routes_rx,
            open_rx,
            from_stack,
            to_stack,
            endpoints,
            paths.clone(),
            network_rx,
            home_unhealthy,
            direct_udp,
            stop.clone(),
        ));
        let node = Self {
            inner: Arc::new(Inner {
                options,
                dialer,
                netmap: Mutex::new(NetMap::default()),
                routes,
                ready,
                stack: netstack::Handle { commands },
                node_key,
                disco,
                endpoints: endpoints_rx,
                paths,
                network,
                home_unhealthy: home_unhealthy_rx,
                lifecycle: Mutex::new(("connecting", None)),
                gate,
                serve_stats,
                published: Mutex::new(None),
            }),
        };
        tokio::spawn(forward(node.inner.clone(), accepted_rx, stop.clone()));
        let inner = node.inner.clone();
        tokio::spawn(async move {
            let mut state = state;
            let mut backoff = Duration::from_secs(2);
            let mut network_rx = inner.network.subscribe();
            let mut remeasure_home = false;
            loop {
                let started = tokio::time::Instant::now();
                let mut network_triggered = false;
                let result = tokio::select! {
                    _ = stop.cancelled() => return,
                    changed = network_rx.changed() => {
                        if changed.is_ok() {
                            network_triggered = true;
                            remeasure_home = true;
                            tracing::info!(
                                proxy = %inner.options.name,
                                "Tailscale network changed; reconnecting control session"
                            );
                        }
                        Ok(())
                    }
                    result = session(&inner, &mut state, &mut remeasure_home) => result,
                };
                if network_triggered {
                    backoff = Duration::from_secs(2);
                    continue;
                }
                if started.elapsed() >= Duration::from_secs(60) {
                    backoff = Duration::from_secs(2);
                }
                if let Err(error) = result {
                    let text = format!("{error:#}");
                    tracing::warn!(proxy = %inner.options.name, error = %text, "Tailscale control session failed; retrying");
                    *inner.lifecycle.lock().unwrap() = ("error", Some(text));
                }
                tokio::select! {
                    _ = stop.cancelled() => return,
                    changed = network_rx.changed() => {
                        if changed.is_ok() {
                            remeasure_home = true;
                            backoff = Duration::from_secs(2);
                        }
                        continue;
                    }
                    _ = tokio::time::sleep(backoff) => {}
                }
                backoff = (backoff * 2).min(Duration::from_secs(60));
            }
        });
        Ok(node)
    }

    /// Waits (briefly) for the first network map.
    async fn wait_ready(&self) -> Result<()> {
        let mut ready = self.inner.ready.subscribe();
        tokio::time::timeout(Duration::from_secs(20), ready.wait_for(|r| r.is_some()))
            .await
            .context("Tailscale is not connected to its tailnet yet")??;
        Ok(())
    }

    /// The device moved to another network: rebind UDP, reconnect relays and
    /// rediscover direct paths now rather than when the old ones time out.
    pub fn network_changed(&self) {
        self.inner.network.send_modify(|n| *n = n.wrapping_add(1));
    }

    /// This node's IPv4 tailnet address while it serves ports, for local
    /// programs to discover (assigned to the TUN interface).
    pub fn serve_address(&self) -> Option<Ipv4Addr> {
        if self.inner.options.serve.is_empty() {
            return None;
        }
        let netmap = self.inner.netmap.lock().unwrap();
        netmap
            .me
            .as_ref()?
            .addresses
            .iter()
            .find_map(|a| match a.addr() {
                IpAddr::V4(v4) => Some(v4),
                IpAddr::V6(_) => None,
            })
    }

    /// Records where [`Self::serve_address`] is assigned, for the status.
    pub fn set_published(&self, interface: Option<String>) {
        *self.inner.published.lock().unwrap() = interface;
    }

    pub fn status(&self) -> Status {
        let inner = &self.inner;
        let (state, error) = inner.lifecycle.lock().unwrap().clone();
        let netmap = inner.netmap.lock().unwrap();
        let paths = inner.paths.lock().unwrap();
        let routes = inner.routes.borrow();
        let region = |id: u32| {
            (id != 0).then(|| {
                netmap
                    .derp
                    .regions
                    .values()
                    .find(|r| r.region_id == id)
                    .map_or_else(|| id.to_string(), |r| r.region_code.clone())
            })
        };
        let exit = routes
            .table
            .iter()
            .find(|(net, _)| net.prefix_len() == 0)
            .map(|(_, peer)| peer.key);
        let mut peers: Vec<PeerStatus> = netmap
            .peers
            .values()
            .map(|peer| {
                let path = paths.get(&peer.key);
                let direct = path.and_then(|p| p.direct);
                let mut peer_routes: Vec<String> = if inner.options.accept_routes {
                    peer.allowed()
                        .iter()
                        .chain(peer.primary_routes.iter())
                        .filter(|net| net.prefix_len() != 0 && !peer.addresses.contains(net))
                        .map(ToString::to_string)
                        .collect()
                } else {
                    Vec::new()
                };
                peer_routes.sort();
                peer_routes.dedup();
                PeerStatus {
                    name: peer.fqdn().split('.').next().unwrap_or_default().to_owned(),
                    address: peer
                        .addresses
                        .iter()
                        .map(|a| a.addr())
                        .find(IpAddr::is_ipv4)
                        .map(|ip| ip.to_string()),
                    os: peer
                        .hostinfo
                        .as_ref()
                        .and_then(|h| h.get("OS"))
                        .and_then(|v| v.as_str())
                        .map(str::to_owned),
                    online: peer.online,
                    path: match (direct, path.is_some_and(|p| p.active)) {
                        (Some(_), _) => "direct",
                        (None, true) => "derp",
                        (None, false) => "idle",
                    },
                    direct: direct.map(|a| a.to_string()),
                    rtt_ms: path.and_then(|p| p.rtt_ms),
                    derp: region(peer.derp_region()),
                    exit_node: exit == Some(peer.key),
                    routes: peer_routes,
                }
            })
            .collect();
        peers.sort_by(|a, b| b.online.cmp(&a.online).then_with(|| a.name.cmp(&b.name)));
        Status {
            state,
            error,
            name: netmap.me.as_ref().map(|me| me.fqdn().to_owned()),
            addresses: netmap
                .me
                .iter()
                .flat_map(|me| me.addresses.iter().map(|a| a.addr().to_string()))
                .collect(),
            home_derp: region(routes.home),
            serve: (!inner.options.serve.is_empty()).then(|| ServeStatus {
                rules: inner.options.serve.clone(),
                active: inner.serve_stats.active.load(Ordering::Relaxed),
                accepted: inner.serve_stats.accepted.load(Ordering::Relaxed),
                denied: inner.serve_stats.denied.load(Ordering::Relaxed),
                interface: inner.published.lock().unwrap().clone(),
            }),
            endpoints: inner
                .endpoints
                .borrow()
                .iter()
                .map(|(a, _)| a.to_string())
                .collect(),
            peers,
        }
    }

    /// The primary tailnet address for a MagicDNS name, `ExtraRecords` entry,
    /// or search-domain name (IPv4 preferred when both IPv4 and IPv6 exist).
    pub fn resolve(&self, name: &str) -> Option<IpAddr> {
        self.resolve_all(name).into_iter().next()
    }

    /// All tailnet IPv4 (A) and IPv6 (AAAA) addresses matching `name` via
    /// MagicDNS, `DNSConfig.ExtraRecords`, and `DNSConfig.Domains`.
    pub fn resolve_all(&self, name: &str) -> Vec<IpAddr> {
        self.inner.netmap.lock().unwrap().resolve_all(name)
    }

    /// The first IPv6 (AAAA) tailnet address matching `name`, if any.
    pub fn resolve_v6(&self, name: &str) -> Option<Ipv6Addr> {
        self.resolve_all(name).into_iter().find_map(|ip| match ip {
            IpAddr::V6(v6) => Some(v6),
            IpAddr::V4(_) => None,
        })
    }

    /// Whether this node routes `ip` (a peer, an accepted subnet route, or
    /// anything through the exit node).
    pub fn routes(&self, ip: IpAddr) -> bool {
        self.inner.routes.borrow().lookup(ip).is_some()
    }

    /// Resolves `host` to a routed IP without leaking queries outside an active
    /// exit node: checks literal IP, MagicDNS/ExtraRecords (A + AAAA), and
    /// tailnet/exit-node DNS over the netstack (UDP with TCP fallback).
    async fn resolve_target_ip(&self, host: &str) -> Result<IpAddr> {
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok(ip);
        }
        let (has_v4, has_v6) = self.inner.netmap.lock().unwrap().local_families();
        let pick_routed = |ips: Vec<IpAddr>| {
            let mut fallback = None;
            for ip in ips {
                if !self.routes(ip) {
                    continue;
                }
                let family_matches = match ip {
                    IpAddr::V4(_) => has_v4,
                    IpAddr::V6(_) => has_v6,
                };
                if family_matches {
                    return Some(ip);
                }
                fallback.get_or_insert(ip);
            }
            fallback
        };
        if let Some(ip) = pick_routed(self.resolve_all(host)) {
            return Ok(ip);
        }
        let exit_active = self.inner.options.exit_node.is_some();
        let servers = {
            let routes = self.inner.routes.borrow().clone();
            self.inner
                .netmap
                .lock()
                .unwrap()
                .dns_servers_for(host, exit_active, &routes)
        };
        if !servers.is_empty() {
            let ips = query_dns_servers(&self.inner.stack, &servers, host, has_v4, has_v6).await?;
            if let Some(ip) = pick_routed(ips) {
                return Ok(ip);
            }
            if exit_active {
                bail!("{host} has no address routed by the exit node");
            }
            bail!("{host} has no address routed by this tailnet");
        }
        if exit_active {
            bail!("{host} cannot be resolved: exit node route is not active yet");
        }
        bail!("{host} is not a node in this tailnet");
    }

    pub async fn dial(&self, host: &str, port: u16) -> Result<BoxStream> {
        self.wait_ready().await?;
        let ip = self.resolve_target_ip(host).await?;
        if !self.routes(ip) {
            let reason = self
                .inner
                .netmap
                .lock()
                .unwrap()
                .diagnose_unrouted(ip, &self.inner.options);
            bail!("{reason}");
        }
        self.inner.stack.connect(SocketAddr::new(ip, port)).await
    }

    /// Opens a UDP datagram session routed through this Tailscale node's
    /// userspace netstack. Implements [`clyntis_protocol::Datagram`].
    pub async fn datagram(&self, target: Target) -> Result<TailscaleDatagram> {
        self.wait_ready().await?;
        let ip = self.resolve_target_ip(&target.host).await?;
        if !self.routes(ip) {
            let reason = self
                .inner
                .netmap
                .lock()
                .unwrap()
                .diagnose_unrouted(ip, &self.inner.options);
            bail!("{reason}");
        }
        let udp = self.inner.stack.bind_udp(ip.is_ipv6(), Some(ip)).await?;
        Ok(TailscaleDatagram {
            node: self.clone(),
            default_remote: SocketAddr::new(ip, target.port),
            default_target: target,
            udp,
        })
    }
}

/// A Tailscale netstack UDP session implementing [`clyntis_protocol::Datagram`].
pub struct TailscaleDatagram {
    node: Node,
    default_target: Target,
    default_remote: SocketAddr,
    udp: netstack::UdpHandle,
}
impl TailscaleDatagram {
    pub fn local_addr(&self) -> SocketAddr {
        self.udp.local_addr()
    }
}
#[async_trait::async_trait]
impl Datagram for TailscaleDatagram {
    async fn send(&self, target: &Target, bytes: &[u8]) -> Result<()> {
        let remote = if target == &self.default_target {
            self.default_remote
        } else {
            let ip = self.node.resolve_target_ip(&target.host).await?;
            if !self.node.routes(ip) {
                let reason = self
                    .node
                    .inner
                    .netmap
                    .lock()
                    .unwrap()
                    .diagnose_unrouted(ip, &self.node.inner.options);
                bail!("{reason}");
            }
            SocketAddr::new(ip, target.port)
        };
        self.udp.send_to(remote, bytes).await
    }

    async fn recv(&self) -> Result<(Target, Vec<u8>)> {
        let (remote, data) = self.udp.recv_from().await?;
        let target = if remote == self.default_remote {
            self.default_target.clone()
        } else {
            Target::new(remote.ip().to_string(), remote.port())?
        };
        Ok((target, data))
    }
}

fn parse_resolver_addr(addr: &str) -> Option<SocketAddr> {
    let trimmed = addr.trim();
    if let Ok(sa) = trimmed.parse::<SocketAddr>() {
        return (sa.port() != 0).then_some(sa);
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Some(SocketAddr::new(ip, 53));
    }
    None
}

fn build_dns_query(txid: u16, name: &str, qtype: u16) -> Result<Vec<u8>> {
    let host = name.trim().trim_end_matches('.');
    ensure!(!host.is_empty(), "empty DNS query name");
    let mut out = Vec::with_capacity(12 + host.len() + 6);
    out.extend_from_slice(&txid.to_be_bytes());
    out.extend_from_slice(&0x0100u16.to_be_bytes()); // Standard query, RD=1
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    out.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
    let mut name_len = 1usize; // root NUL byte
    for label in host.split('.') {
        let bytes = label.as_bytes();
        ensure!(
            !bytes.is_empty() && bytes.len() <= 63,
            "invalid DNS label in {host}"
        );
        name_len += 1 + bytes.len();
        ensure!(name_len <= 255, "DNS name too long: {host}");
        out.push(bytes.len() as u8);
        out.extend_from_slice(bytes);
    }
    out.push(0);
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // QCLASS=IN
    Ok(out)
}

fn skip_dns_name(packet: &[u8], mut offset: usize) -> Result<usize> {
    let mut steps = 0usize;
    loop {
        let byte = *packet
            .get(offset)
            .context("truncated DNS name in response")?;
        if byte == 0 {
            return Ok(offset + 1);
        }
        match byte & 0xc0 {
            0xc0 => {
                ensure!(offset + 2 <= packet.len(), "truncated DNS pointer");
                return Ok(offset + 2);
            }
            0x00 => {
                offset += 1 + usize::from(byte);
                ensure!(offset <= packet.len(), "truncated DNS label");
            }
            _ => bail!("invalid DNS label prefix {byte:#x}"),
        }
        steps += 1;
        ensure!(steps <= 128, "DNS name too deep");
    }
}

/// Parses A and AAAA answer records from an RFC 1035 DNS wire response.
/// Returns `(truncated, ips)`.
fn parse_dns_response(txid: u16, packet: &[u8]) -> Result<(bool, Vec<IpAddr>)> {
    ensure!(packet.len() >= 12, "DNS response too short");
    let got_id = u16::from_be_bytes([packet[0], packet[1]]);
    ensure!(got_id == txid, "DNS response transaction ID mismatch");
    ensure!(packet[2] & 0x80 != 0, "DNS packet is not a response");
    let truncated = (packet[2] & 0x02) != 0;
    let rcode = packet[3] & 0x0f;
    if rcode != 0 {
        return Ok((truncated, Vec::new()));
    }
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]);
    let ancount = u16::from_be_bytes([packet[6], packet[7]]);
    let mut offset = 12usize;
    for _ in 0..qdcount {
        offset = skip_dns_name(packet, offset)?;
        ensure!(offset + 4 <= packet.len(), "truncated DNS question");
        offset += 4;
    }
    let mut ips = Vec::new();
    for _ in 0..ancount {
        offset = skip_dns_name(packet, offset)?;
        ensure!(offset + 10 <= packet.len(), "truncated DNS answer header");
        let rtype = u16::from_be_bytes([packet[offset], packet[offset + 1]]);
        let rclass = u16::from_be_bytes([packet[offset + 2], packet[offset + 3]]);
        let rdlen = u16::from_be_bytes([packet[offset + 8], packet[offset + 9]]) as usize;
        offset += 10;
        let rdata = packet
            .get(offset..offset + rdlen)
            .context("truncated DNS answer rdata")?;
        offset += rdlen;
        if rclass == 1 {
            if rtype == 1 && rdlen == 4 {
                let ip = IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(rdata).unwrap()));
                if !ips.contains(&ip) {
                    ips.push(ip);
                }
            } else if rtype == 28 && rdlen == 16 {
                let ip = IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(rdata).unwrap()));
                if !ips.contains(&ip) {
                    ips.push(ip);
                }
            }
        }
    }
    Ok((truncated, ips))
}

async fn query_dns_udp(
    stack: &netstack::Handle,
    server: SocketAddr,
    name: &str,
    qtype: u16,
) -> Result<(bool, Vec<IpAddr>)> {
    let txid: u16 = rand::random();
    let query = build_dns_query(txid, name, qtype)?;
    let udp = stack.bind_udp(server.is_ipv6(), Some(server.ip())).await?;
    udp.send_to(server, &query).await?;
    let deadline = tokio::time::Instant::now() + DNS_UDP_TIMEOUT;
    loop {
        let (src, resp) = tokio::time::timeout_at(deadline, udp.recv_from())
            .await
            .context("tailnet DNS UDP query timed out")??;
        if src != server {
            continue;
        }
        if let Ok(parsed) = parse_dns_response(txid, &resp) {
            return Ok(parsed);
        }
    }
}

async fn query_dns_tcp(
    stack: &netstack::Handle,
    server: SocketAddr,
    name: &str,
    qtype: u16,
) -> Result<Vec<IpAddr>> {
    let txid: u16 = rand::random();
    let query = build_dns_query(txid, name, qtype)?;
    tokio::time::timeout(DNS_TCP_TIMEOUT, async {
        let mut stream = stack.connect(server).await?;
        let len = u16::try_from(query.len()).context("DNS query too large")?;
        let mut framed = Vec::with_capacity(2 + query.len());
        framed.extend_from_slice(&len.to_be_bytes());
        framed.extend_from_slice(&query);
        stream.write_all(&framed).await?;
        stream.flush().await?;
        let mut header = [0u8; 2];
        stream.read_exact(&mut header).await?;
        let resp_len = u16::from_be_bytes(header) as usize;
        ensure!(resp_len >= 12, "short TCP DNS response");
        let mut body = vec![0u8; resp_len];
        stream.read_exact(&mut body).await?;
        let (_, ips) = parse_dns_response(txid, &body)?;
        Ok(ips)
    })
    .await
    .context("tailnet DNS TCP query timed out")?
}

async fn query_dns_record(
    stack: &netstack::Handle,
    server: SocketAddr,
    name: &str,
    qtype: u16,
) -> Result<Vec<IpAddr>> {
    match query_dns_udp(stack, server, name, qtype).await {
        Ok((false, ips)) => Ok(ips),
        Ok((true, _)) | Err(_) => query_dns_tcp(stack, server, name, qtype).await,
    }
}

async fn query_dns_servers(
    stack: &netstack::Handle,
    servers: &[SocketAddr],
    name: &str,
    want_v4: bool,
    want_v6: bool,
) -> Result<Vec<IpAddr>> {
    let mut last_err = None;
    for &server in servers {
        let (res_v4, res_v6) = tokio::join!(
            async {
                if want_v4 {
                    query_dns_record(stack, server, name, 1).await
                } else {
                    Ok(Vec::new())
                }
            },
            async {
                if want_v6 {
                    query_dns_record(stack, server, name, 28).await
                } else {
                    Ok(Vec::new())
                }
            }
        );
        let mut ips = Vec::new();
        match res_v4 {
            Ok(v4) => ips.extend(v4),
            Err(err) => last_err = Some(err),
        }
        match res_v6 {
            Ok(v6) => {
                for ip in v6 {
                    if !ips.contains(&ip) {
                        ips.push(ip);
                    }
                }
            }
            Err(err) => {
                if last_err.is_none() {
                    last_err = Some(err);
                }
            }
        }
        if !ips.is_empty() {
            return Ok(ips);
        }
    }
    if let Some(err) = last_err {
        return Err(err);
    }
    Ok(Vec::new())
}

/// Answers a `MapResponse.PingRequest` by fetching its callback URL without
/// blocking the map-poll stream.
fn spawn_ping_request(dialer: Arc<dyn Dialer>, ping: tailcfg::PingRequest) {
    if ping.url.is_empty() {
        return;
    }
    tokio::spawn(async move {
        let result: Result<()> = tokio::time::timeout(PING_REQUEST_TIMEOUT, async {
            let uri: http::Uri = ping.url.parse().context("invalid PingRequest URL")?;
            let tls = match uri.scheme_str() {
                Some("https") => true,
                Some("http") => false,
                _ => bail!("unsupported PingRequest scheme"),
            };
            let raw_host = uri.host().context("PingRequest URL missing host")?;
            let port = uri.port_u16().unwrap_or(if tls { 443 } else { 80 });
            let default_port = if tls { 443 } else { 80 };
            let host_header = if port == default_port {
                raw_host.to_owned()
            } else {
                format!("{raw_host}:{port}")
            };
            let connect_host = raw_host
                .strip_prefix('[')
                .and_then(|s| s.strip_suffix(']'))
                .unwrap_or(raw_host);
            let path = uri.path_and_query().map(|pq| pq.as_str()).unwrap_or("/");
            let mut stream = if tls {
                dialer.connect_tls(connect_host, port).await?
            } else {
                dialer.connect_tcp(connect_host, port).await?
            };
            let response = http1::request(
                &mut stream,
                "GET",
                &host_header,
                path,
                &[("Connection", "close")],
            )
            .await?;
            let _ = http1::body(&mut stream, response, 16 * 1024).await;
            Ok(())
        })
        .await
        .context("PingRequest timed out")
        .and_then(|r| r);
        if let Err(error) = result {
            tracing::debug!(url = %ping.url, error = %format!("{error:#}"), "Tailscale PingRequest failed");
        }
    });
}

/// Only explicit auth/registration rejections (`401`/`403`) should clear
/// `state.registered`; transient 4xx responses (`429`, `400`, `408`, etc.)
/// must preserve enrollment so one-time auth keys are not bricked.
fn should_clear_registered(error: &anyhow::Error) -> bool {
    error
        .downcast_ref::<control::HttpStatusError>()
        .is_some_and(|e| {
            matches!(
                e.status,
                http::StatusCode::UNAUTHORIZED | http::StatusCode::FORBIDDEN
            )
        })
}

/// Relays each accepted `serve` connection to its local target, TLS and all.
async fn forward(
    inner: Arc<Inner>,
    mut accepted: mpsc::Receiver<netstack::Accepted>,
    stop: CancellationToken,
) {
    loop {
        let netstack::Accepted {
            remote,
            port,
            mut stream,
        } = tokio::select! {
            _ = stop.cancelled() => return,
            next = accepted.recv() => match next {
                Some(next) => next,
                None => return,
            },
        };
        let Some(rule) = inner.options.serve.iter().find(|rule| rule.port == port) else {
            continue;
        };
        let target = rule.to;
        let peer = inner.netmap.lock().unwrap().name_of(remote.ip());
        tracing::info!(proxy = %inner.options.name, peer = ?peer, %remote, port, %target, "Tailscale serve accepted a connection");
        let stop = stop.clone();
        tokio::spawn(async move {
            let started = tokio::time::Instant::now();
            let mut local = match tokio::net::TcpStream::connect(target).await {
                Ok(local) => local,
                Err(error) => {
                    tracing::warn!(%remote, %target, %error, "Tailscale serve: local target refused");
                    return;
                }
            };
            let _ = local.set_nodelay(true);
            // Byte counts tell a service that never answered from a peer that
            // never received the answer (a TLS handshake stuck on the path).
            let result = tokio::select! {
                _ = stop.cancelled() => return,
                result = tokio::io::copy_bidirectional(&mut stream, &mut local) => result,
            };
            let millis = started.elapsed().as_millis() as u64;
            match result {
                Ok((from_peer, to_peer)) => {
                    tracing::info!(%remote, port, from_peer, to_peer, millis, "Tailscale serve connection closed")
                }
                Err(error) => {
                    tracing::info!(%remote, port, %error, millis, "Tailscale serve connection failed")
                }
            }
        });
    }
}

fn hostinfo(options: &Options, home: u32) -> Hostinfo {
    Hostinfo {
        ipn_version: format!("clyntis-{}", env!("CARGO_PKG_VERSION")),
        os: options.os.clone(),
        hostname: options.hostname.clone(),
        net_info: (home != 0).then(|| NetInfo {
            preferred_derp: home,
            ..Default::default()
        }),
        app: Some("clyntis".into()),
    }
}

/// Whether `home` is present in `derp`, not marked `avoid` or
/// `no_measure_no_home`, and has at least one relay node.
fn is_eligible_home(derp: &DerpMap, home: u32) -> bool {
    home != 0
        && derp.regions.values().any(|r| {
            r.region_id == home
                && !r.avoid
                && !r.no_measure_no_home
                && r.nodes.iter().any(|n| !n.stun_only)
        })
}

/// Picks the home DERP region with the fastest TLS handshake, optionally
/// skipping an unhealthy region first before falling back to all regions.
async fn choose_home(
    dialer: &Arc<dyn Dialer>,
    derp: &DerpMap,
    skip_region: Option<u32>,
) -> Option<u32> {
    async fn probe_all(
        dialer: &Arc<dyn Dialer>,
        derp: &DerpMap,
        skip_region: Option<u32>,
    ) -> Option<u32> {
        let sem = Arc::new(tokio::sync::Semaphore::new(4));
        let mut probes = tokio::task::JoinSet::new();
        for region in derp.regions.values() {
            if region.avoid || region.no_measure_no_home || skip_region == Some(region.region_id) {
                continue;
            }
            let nodes: Vec<_> = region
                .nodes
                .iter()
                .filter(|n| !n.stun_only)
                .cloned()
                .collect();
            if nodes.is_empty() {
                continue;
            }
            let (dialer, id, sem) = (dialer.clone(), region.region_id, sem.clone());
            probes.spawn(async move {
                let _permit = sem.acquire_owned().await.ok()?;
                for node in nodes.into_iter().take(2) {
                    let started = tokio::time::Instant::now();
                    let port = if node.derp_port == 0 {
                        443
                    } else {
                        node.derp_port
                    };
                    if let Ok(Ok(_)) = tokio::time::timeout(
                        Duration::from_secs(4),
                        dialer.connect_tls(&node.host_name, port),
                    )
                    .await
                    {
                        return Some((started.elapsed(), id));
                    }
                }
                None
            });
        }
        let mut best: Option<(Duration, u32)> = None;
        while let Some(result) = probes.join_next().await {
            if let Ok(Some(found)) = result
                && best.is_none_or(|b| found.0 < b.0)
            {
                best = Some(found);
            }
        }
        best.map(|(_, id)| id)
    }
    if let Some(chosen) = probe_all(dialer, derp, skip_region).await {
        return Some(chosen);
    }
    if skip_region.is_some() {
        return probe_all(dialer, derp, None).await;
    }
    None
}

async fn session(inner: &Arc<Inner>, state: &mut State, remeasure_home: &mut bool) -> Result<()> {
    let options = &inner.options;
    let server = ServerUrl::parse(&options.control_url)?;
    let mut control = Control::connect(inner.dialer.clone(), &server, &state.machine).await?;
    if !state.registered {
        let mut rotated = false;
        loop {
            let auth = options
                .auth_key
                .clone()
                .filter(|k| !k.is_empty())
                .map(|auth_key| RegisterAuth { auth_key });
            if auth.is_none() && state.old_node_key.is_none() {
                bail!("auth-key is required to join the tailnet");
            }
            let response = control
                .register(&RegisterRequest {
                    version: CAPABILITY_VERSION,
                    node_key: NodeKey(state.node.public()),
                    old_node_key: NodeKey(state.old_node_key.unwrap_or_default()),
                    auth,
                    hostinfo: hostinfo(options, state.home_derp),
                    ephemeral: options.ephemeral,
                })
                .await?;
            if response.node_key_expired {
                if rotated {
                    bail!("Tailscale node key remained expired after rotation");
                }
                tracing::info!(
                    proxy = %options.name,
                    "Tailscale node key expired during registration; rotating key"
                );
                state.rotate_node_key(&options.state_path)?;
                inner.node_key.send_replace(state.node.clone());
                rotated = true;
                continue;
            }
            if !response.error.is_empty() {
                bail!("Tailscale login refused: {}", response.error);
            }
            if !response.machine_authorized {
                if !response.auth_url.is_empty() {
                    bail!("Tailscale login needs approval at {}", response.auth_url);
                }
                bail!("Tailscale node is waiting for admin approval");
            }
            state.registered = true;
            state.old_node_key = None;
            state.save(&options.state_path)?;
            tracing::info!(proxy = %options.name, "Tailscale node registered");
            break;
        }
    }
    let disco = inner.disco.public().disco();
    let mut endpoints = inner.endpoints.clone();
    let request = |home: u32, stream: bool, endpoints: &magic::Endpoints| MapRequest {
        version: CAPABILITY_VERSION,
        compress: "zstd",
        keep_alive: true,
        node_key: NodeKey(state.node.public()),
        disco_key: disco.clone(),
        stream,
        hostinfo: hostinfo(options, home),
        omit_peers: !stream,
        endpoints: endpoints.iter().map(|(addr, _)| addr.to_string()).collect(),
        endpoint_types: endpoints.iter().map(|(_, kind)| *kind).collect(),
    };
    let mut home = state.home_derp;
    let current = endpoints.borrow_and_update().clone();
    let mut stream = match control.map(&request(home, true, &current)).await {
        Ok(stream) => stream,
        // Only explicit auth/registration rejections (401/403) clear
        // `registered`; transient errors (429, 400, 408, 5xx) preserve it.
        Err(error) if should_clear_registered(&error) => {
            state.registered = false;
            state.save(&options.state_path)?;
            return Err(error.context("Tailscale node key no longer accepted; logging in again"));
        }
        Err(error) => return Err(error),
    };
    let mut announced = false;
    let mut home_unhealthy = inner.home_unhealthy.clone();
    let _ = home_unhealthy.borrow_and_update();
    let mut watchdog = tokio::time::Instant::now() + MAP_WATCHDOG_TIMEOUT;
    loop {
        let mut map = tokio::select! {
            map = stream.next() => {
                watchdog = tokio::time::Instant::now() + MAP_WATCHDOG_TIMEOUT;
                match map? {
                    Some(map) => map,
                    None => break,
                }
            }
            _ = tokio::time::sleep_until(watchdog) => {
                bail!("Tailscale control map stream timed out waiting for keepalive");
            }
            // New UDP candidates: tell control so peers can try direct paths.
            changed = endpoints.changed() => {
                if changed.is_ok() {
                    let current = endpoints.borrow_and_update().clone();
                    let mut update = control.map(&request(home, false, &current)).await?;
                    let _ = tokio::time::timeout(Duration::from_secs(10), update.next()).await;
                }
                continue;
            }
            // Repeated home DERP failures: re-measure and switch home region.
            changed = home_unhealthy.changed() => {
                if changed.is_ok() {
                    let _ = home_unhealthy.borrow_and_update();
                    let derp = inner.netmap.lock().unwrap().derp.clone();
                    if !derp.regions.is_empty()
                        && let Some(chosen) = choose_home(&inner.dialer, &derp, Some(home)).await
                        && chosen != home
                    {
                        tracing::info!(
                            proxy = %options.name,
                            old_home = home,
                            new_home = chosen,
                            "Tailscale switching home DERP after repeated failures"
                        );
                        home = chosen;
                        state.home_derp = chosen;
                        let _ = state.save(&options.state_path);
                        let routes = inner.netmap.lock().unwrap().routes(options, home);
                        inner.routes.send_replace(routes);
                        let current = endpoints.borrow().clone();
                        let mut update = control.map(&request(home, false, &current)).await?;
                        let _ = tokio::time::timeout(Duration::from_secs(10), update.next()).await;
                    }
                }
                continue;
            }
        };
        if let Some(ping) = map.ping_request.take() {
            spawn_ping_request(inner.dialer.clone(), ping);
        }
        if map.keep_alive
            && map.node.is_none()
            && map.derp_map.is_none()
            && map.peers.is_none()
            && map.peers_changed.is_empty()
            && map.peers_removed.is_empty()
            && map.peers_changed_patch.is_empty()
            && map.online_change.is_empty()
            && map.dns_config.is_none()
            && map.packet_filter.is_none()
            && map.packet_filters.is_none()
        {
            continue;
        }
        let (routes, me, peers, derp, gate, subnet_routes) = {
            let mut netmap = inner.netmap.lock().unwrap();
            netmap.apply(map);
            let mut subnet_routes: Vec<String> = if options.accept_routes {
                netmap
                    .peers
                    .values()
                    .filter(|p| !p.key.is_zero() && !p.expired)
                    .flat_map(|p| p.allowed().iter().chain(p.primary_routes.iter()))
                    .filter(|net| net.prefix_len() != 0)
                    .filter(|net| !netmap.peers.values().any(|p| p.addresses.contains(net)))
                    .map(ToString::to_string)
                    .collect()
            } else {
                Vec::new()
            };
            subnet_routes.sort();
            subnet_routes.dedup();
            (
                netmap.routes(options, home),
                netmap.me.clone(),
                netmap.peers.len(),
                netmap.derp.clone(),
                netmap.gate(&options.serve),
                subnet_routes,
            )
        };
        inner.gate.send_if_modified(|current| {
            let changed = *current != gate;
            if changed {
                *current = gate;
            }
            changed
        });
        if let Some(me) = &me {
            if me.expired {
                tracing::warn!(
                    proxy = %options.name,
                    "Tailscale node key expired in MapResponse; rotating key and re-registering"
                );
                state.rotate_node_key(&options.state_path)?;
                inner.node_key.send_replace(state.node.clone());
                bail!("Tailscale node key expired; rotated key and re-registering");
            }
            if me.key != state.node.public() {
                bail!("control server returned another node key");
            }
        }
        // Choose or re-measure the home DERP region whenever it has not been
        // announced, a network change occurred, or the saved region became
        // ineligible (`avoid`, `no_measure_no_home`, or removed).
        let eligible = is_eligible_home(&derp, home);
        let need_home = !derp.regions.is_empty() && (!announced || *remeasure_home || !eligible);
        if need_home {
            announced = true;
            if *remeasure_home || !eligible {
                if let Some(chosen) = choose_home(&inner.dialer, &derp, None).await {
                    home = chosen;
                    state.home_derp = chosen;
                    let _ = state.save(&options.state_path);
                }
                *remeasure_home = false;
            }
            let current = endpoints.borrow().clone();
            let mut update = control.map(&request(home, false, &current)).await?;
            let _ = tokio::time::timeout(Duration::from_secs(10), update.next()).await;
        }
        let routes = Routes { home, ..routes };
        inner.routes.send_replace(routes);
        if let Some(me) = me {
            let _ = inner
                .stack
                .commands
                .send(netstack::Command::Addresses(me.addresses.clone()))
                .await;
            let first = inner.ready.borrow().is_none();
            if first {
                tracing::info!(
                    proxy = %options.name,
                    name = %me.fqdn(),
                    addresses = ?me.addresses.iter().map(IpNet::addr).collect::<Vec<_>>(),
                    peers,
                    accept_routes = options.accept_routes,
                    subnet_routes = ?subnet_routes,
                    home_derp = home,
                    "Tailscale joined the tailnet"
                );
            }
            inner.ready.send_replace(Some(me.fqdn().to_owned()));
            *inner.lifecycle.lock().unwrap() = ("running", None);
        }
    }
    bail!("Tailscale network map stream ended")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::key::Public;

    fn peer(id: i64, name: &str, address: &str, allowed: &[&str]) -> tailcfg::Node {
        tailcfg::Node {
            id,
            name: format!("{name}.tail.ts.net."),
            key: Public([id as u8; 32]),
            addresses: vec![address.parse().unwrap()],
            allowed_ips: Some(allowed.iter().map(|a| a.parse().unwrap()).collect()),
            home_derp: 2,
            ..Default::default()
        }
    }

    fn options(exit: Option<&str>, accept_routes: bool) -> Options {
        Options {
            name: "ts".into(),
            auth_key: None,
            hostname: "me".into(),
            control_url: "https://controlplane.tailscale.com".into(),
            state_path: "/tmp/unused".into(),
            ephemeral: false,
            accept_routes,
            exit_node: exit.map(str::to_owned),
            os: "macOS".into(),
            serve: vec![],
            direct_udp: true,
        }
    }

    fn netmap() -> NetMap {
        let mut map = NetMap::default();
        for node in [
            peer(
                1,
                "pi5",
                "100.104.16.87/32",
                &["100.104.16.87/32", "192.168.8.0/24"],
            ),
            peer(
                2,
                "exit",
                "100.64.0.2/32",
                &["100.64.0.2/32", "0.0.0.0/0", "::/0"],
            ),
        ] {
            map.peers.insert(node.id, node);
        }
        map
    }

    #[test]
    fn routes_peers_and_only_opted_in_subnets_and_exit_nodes() {
        let map = netmap();
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let plain = map.routes(&options(None, false), 2);
        assert_eq!(
            plain.lookup(ip("100.104.16.87")).unwrap().key,
            Public([1; 32])
        );
        assert!(
            plain.lookup(ip("192.168.8.10")).is_none(),
            "subnet routes need accept-routes"
        );
        assert!(
            plain.lookup(ip("8.8.8.8")).is_none(),
            "no exit node selected"
        );
        let routed = map.routes(&options(Some("exit"), true), 2);
        assert_eq!(
            routed.lookup(ip("192.168.8.10")).unwrap().key,
            Public([1; 32])
        );
        assert_eq!(routed.lookup(ip("8.8.8.8")).unwrap().key, Public([2; 32]));
        // A peer's own address beats the exit node's default route.
        assert_eq!(
            routed.lookup(ip("100.104.16.87")).unwrap().key,
            Public([1; 32])
        );
        // The exit node can be named by its tailnet address too.
        let by_ip = map.routes(&options(Some("100.64.0.2"), false), 2);
        assert_eq!(by_ip.lookup(ip("1.1.1.1")).unwrap().key, Public([2; 32]));
    }

    #[test]
    fn finds_peers_by_full_and_short_magicdns_names() {
        let map = netmap();
        assert_eq!(map.find("pi5").unwrap().id, 1);
        assert_eq!(map.find("PI5.tail.ts.net.").unwrap().id, 1);
        assert!(map.find("pi5.example.com").is_none());
    }

    #[test]
    fn prefers_primary_routes_and_online_ha_subnet_routers() {
        let mut map = NetMap::default();
        let mut standby = peer(
            1,
            "router-a",
            "100.64.0.10/32",
            &["100.64.0.10/32", "192.168.2.0/24"],
        );
        standby.online = Some(true);
        let mut primary = peer(
            2,
            "router-b",
            "100.64.0.11/32",
            &["100.64.0.11/32", "192.168.2.0/24"],
        );
        primary.primary_routes = vec!["192.168.2.0/24".parse().unwrap()];
        primary.online = Some(true);
        map.peers.insert(standby.id, standby);
        map.peers.insert(primary.id, primary);

        let routes = map.routes(&options(None, true), 2);
        assert_eq!(
            routes.lookup("192.168.2.1".parse().unwrap()).unwrap().key,
            Public([2; 32])
        );

        // When neither has PrimaryRoutes, an online peer beats an offline peer.
        let mut ha = NetMap::default();
        let mut offline = peer(
            3,
            "offline-gw",
            "100.64.0.12/32",
            &["100.64.0.12/32", "192.168.2.0/24"],
        );
        offline.online = Some(false);
        let mut online = peer(
            4,
            "online-gw",
            "100.64.0.13/32",
            &["100.64.0.13/32", "192.168.2.0/24"],
        );
        online.online = Some(true);
        ha.peers.insert(offline.id, offline);
        ha.peers.insert(online.id, online);
        let ha_routes = ha.routes(&options(None, true), 2);
        assert_eq!(
            ha_routes
                .lookup("192.168.2.1".parse().unwrap())
                .unwrap()
                .key,
            Public([4; 32])
        );
    }

    #[test]
    fn diagnoses_unrouted_subnet_reasons() {
        let ip: IpAddr = "192.168.2.1".parse().unwrap();
        let mut map = NetMap::default();
        let mut unapproved = peer(1, "nas", "100.64.0.5/32", &["100.64.0.5/32"]);
        unapproved.hostinfo = Some(serde_json::json!({ "RoutableIPs": ["192.168.2.0/24"] }));
        map.peers.insert(unapproved.id, unapproved);
        let msg = map.diagnose_unrouted(ip, &options(None, true));
        assert!(
            msg.contains("unapproved subnet route 192.168.2.0/24"),
            "{msg}"
        );
        assert!(msg.contains("nas"), "{msg}");

        let mut approved_map = NetMap::default();
        approved_map.peers.insert(
            2,
            peer(
                2,
                "gw",
                "100.64.0.6/32",
                &["100.64.0.6/32", "192.168.2.0/24"],
            ),
        );
        let disabled_msg = approved_map.diagnose_unrouted(ip, &options(None, false));
        assert!(
            disabled_msg.contains("accept-routes is disabled"),
            "{disabled_msg}"
        );
        assert!(disabled_msg.contains("gw"), "{disabled_msg}");

        let mut expired_map = NetMap::default();
        let mut exp = peer(
            3,
            "old-gw",
            "100.64.0.7/32",
            &["100.64.0.7/32", "192.168.2.0/24"],
        );
        exp.expired = true;
        expired_map.peers.insert(exp.id, exp);
        let expired_msg = expired_map.diagnose_unrouted(ip, &options(None, true));
        assert!(expired_msg.contains("expired peer old-gw"), "{expired_msg}");

        let plain_msg = NetMap::default().diagnose_unrouted(ip, &options(None, true));
        assert!(
            plain_msg.contains("not routed by this tailnet"),
            "{plain_msg}"
        );
    }

    #[test]
    fn serve_allow_names_resolve_against_the_network_map() {
        let map = netmap();
        let rule = |port, allow: Option<&[&str]>| ServeRule {
            port,
            to: "127.0.0.1:47821".parse().unwrap(),
            allow: allow.map(|names| names.iter().map(|n| n.to_string()).collect()),
        };
        let gate = map.gate(&[
            rule(47821, Some(&["PI5", "100.101.102.103", "gone-phone"])),
            rule(8080, None),
        ]);
        assert_eq!(
            gate.ports[&47821],
            Some(vec![
                "100.101.102.103".parse().unwrap(),
                "100.104.16.87".parse().unwrap(),
            ])
        );
        assert_eq!(gate.ports[&8080], None);
        assert_eq!(
            map.name_of("100.104.16.87".parse().unwrap()).as_deref(),
            Some("pi5")
        );
    }

    #[test]
    fn applies_incremental_map_updates() {
        let mut map = netmap();
        map.apply(MapResponse {
            peers_removed: vec![2],
            peers_changed_patch: vec![tailcfg::PeerChange {
                node_id: 1,
                derp_region: 9,
                ..Default::default()
            }],
            ..Default::default()
        });
        assert!(!map.peers.contains_key(&2));
        assert_eq!(map.peers[&1].derp_region(), 9);
    }

    #[test]
    fn netmap_tracks_packet_filter_and_incremental_chunks() {
        let mut map = netmap();
        // Without PacketFilter from control, Gate leaves packet_filter as None.
        assert!(map.gate(&[]).packet_filter.is_none());

        let rule_a = tailcfg::FilterRule {
            src_ips: vec!["100.104.16.87".into()],
            src_bits: vec![],
            dst_ports: vec![tailcfg::NetPortRange {
                ip: "100.64.0.1".into(),
                bits: None,
                ports: tailcfg::PortRange {
                    first: 8080,
                    last: 8080,
                },
            }],
            ip_proto: vec![6],
        };
        let rule_b = tailcfg::FilterRule {
            src_ips: vec!["100.64.0.2".into()],
            src_bits: vec![],
            dst_ports: vec![tailcfg::NetPortRange {
                ip: "100.64.0.1".into(),
                bits: None,
                ports: tailcfg::PortRange {
                    first: 22,
                    last: 22,
                },
            }],
            ip_proto: vec![6],
        };
        map.apply(MapResponse {
            packet_filter: Some(vec![rule_a]),
            ..Default::default()
        });
        let pf = map.gate(&[]).packet_filter.unwrap();
        assert!(pf.allows_tcp(
            "100.104.16.87".parse().unwrap(),
            "100.64.0.1".parse().unwrap(),
            8080
        ));
        assert!(!pf.allows_tcp(
            "100.64.0.2".parse().unwrap(),
            "100.64.0.1".parse().unwrap(),
            22
        ));

        // Add incremental chunk "ssh".
        map.apply(MapResponse {
            packet_filters: Some(BTreeMap::from([("ssh".into(), Some(vec![rule_b]))])),
            ..Default::default()
        });
        let pf = map.gate(&[]).packet_filter.unwrap();
        assert!(pf.allows_tcp(
            "100.104.16.87".parse().unwrap(),
            "100.64.0.1".parse().unwrap(),
            8080
        ));
        assert!(pf.allows_tcp(
            "100.64.0.2".parse().unwrap(),
            "100.64.0.1".parse().unwrap(),
            22
        ));

        // `"*": null` clears all previous chunks (including "base").
        map.apply(MapResponse {
            packet_filters: Some(BTreeMap::from([("*".into(), None)])),
            ..Default::default()
        });
        let pf = map.gate(&[]).packet_filter.unwrap();
        assert!(!pf.allows_tcp(
            "100.104.16.87".parse().unwrap(),
            "100.64.0.1".parse().unwrap(),
            8080
        ));
        assert!(!pf.allows_tcp(
            "100.64.0.2".parse().unwrap(),
            "100.64.0.1".parse().unwrap(),
            22
        ));
    }

    #[test]
    fn home_derp_eligibility_rejects_avoid_and_no_measure_no_home() {
        let region = |id, avoid, no_measure_no_home, stun_only| tailcfg::DerpRegion {
            region_id: id,
            region_code: format!("r{id}"),
            avoid,
            no_measure_no_home,
            nodes: vec![tailcfg::DerpNode {
                name: format!("{id}a"),
                host_name: format!("derp{id}.test"),
                stun_only,
                ..Default::default()
            }],
        };
        let derp = DerpMap {
            regions: BTreeMap::from([
                ("1".into(), region(1, false, false, false)),
                ("2".into(), region(2, true, false, false)),
                ("3".into(), region(3, false, true, false)),
                ("4".into(), region(4, false, false, true)),
            ]),
        };
        assert!(is_eligible_home(&derp, 1));
        assert!(!is_eligible_home(&derp, 2));
        assert!(!is_eligible_home(&derp, 3));
        assert!(!is_eligible_home(&derp, 4));
        assert!(!is_eligible_home(&derp, 99));
        assert!(!is_eligible_home(&derp, 0));
    }

    #[test]
    fn delta_map_preserves_peers_and_endpoints_on_empty_arrays_and_full_peers_ignores_deltas() {
        let mut map = netmap();
        map.peers.get_mut(&1).unwrap().endpoints = vec!["198.51.100.1:41641".into()];

        // Empty `Peers: []` in a delta update MUST NOT wipe existing peers.
        map.apply(MapResponse {
            peers: Some(vec![]),
            ..Default::default()
        });
        assert_eq!(map.peers.len(), 2);
        assert!(map.peers.contains_key(&1));
        assert!(map.peers.contains_key(&2));

        // Empty `PeerChange.Endpoints: []` MUST NOT wipe peer endpoints.
        map.apply(MapResponse {
            peers_changed_patch: vec![tailcfg::PeerChange {
                node_id: 1,
                endpoints: Some(vec![]),
                ..Default::default()
            }],
            ..Default::default()
        });
        assert_eq!(map.peers[&1].endpoints, vec!["198.51.100.1:41641"]);

        // Non-empty full `Peers` replaces map and ignores `PeersChanged`/`PeersRemoved`.
        map.apply(MapResponse {
            peers: Some(vec![peer(
                10,
                "fresh",
                "100.64.0.10/32",
                &["100.64.0.10/32"],
            )]),
            peers_changed: vec![peer(11, "ignored", "100.64.0.11/32", &["100.64.0.11/32"])],
            peers_removed: vec![10],
            ..Default::default()
        });
        assert_eq!(map.peers.len(), 1);
        assert!(map.peers.contains_key(&10));
        assert!(!map.peers.contains_key(&11));
    }

    #[test]
    fn resolves_ipv6_aaaa_extra_records_and_search_domains() {
        let mut map = NetMap::default();
        let mut dual = peer(1, "dual", "100.64.0.10/32", &["100.64.0.10/32"]);
        dual.addresses
            .push("fd7a:115c:a1e0::10/128".parse().unwrap());
        let mut v6only = peer(
            2,
            "v6only",
            "fd7a:115c:a1e0::20/128",
            &["fd7a:115c:a1e0::20/128"],
        );
        v6only.addresses = vec!["fd7a:115c:a1e0::20/128".parse().unwrap()];
        map.peers.insert(dual.id, dual);
        map.peers.insert(v6only.id, v6only);
        map.dns_config = Some(tailcfg::DnsConfig {
            domains: vec!["corp.internal".into()],
            extra_records: vec![
                tailcfg::DnsRecord {
                    name: "api.corp.internal.".into(),
                    record_type: "A".into(),
                    value: "100.64.0.50".into(),
                },
                tailcfg::DnsRecord {
                    name: "api.corp.internal.".into(),
                    record_type: "AAAA".into(),
                    value: "fd7a:115c:a1e0::50".into(),
                },
            ],
            ..Default::default()
        });

        // Dual-stack peer returns IPv4 + IPv6 (IPv4 first).
        assert_eq!(
            map.resolve_all("dual"),
            vec![
                "100.64.0.10".parse::<IpAddr>().unwrap(),
                "fd7a:115c:a1e0::10".parse::<IpAddr>().unwrap(),
            ]
        );
        // IPv6-only peer resolves to its AAAA address.
        assert_eq!(
            map.resolve_all("v6only"),
            vec!["fd7a:115c:a1e0::20".parse::<IpAddr>().unwrap()]
        );
        // Single-label query expands via `DNSConfig.Domains` and matches ExtraRecords A + AAAA.
        assert_eq!(
            map.resolve_all("api"),
            vec![
                "100.64.0.50".parse::<IpAddr>().unwrap(),
                "fd7a:115c:a1e0::50".parse::<IpAddr>().unwrap(),
            ]
        );
    }

    #[test]
    fn smart_4xx_clears_registered_only_on_401_and_403() {
        let mk = |status: http::StatusCode| -> anyhow::Error {
            control::HttpStatusError {
                operation: "map request",
                status,
                body: String::new(),
            }
            .into()
        };
        assert!(should_clear_registered(&mk(http::StatusCode::UNAUTHORIZED)));
        assert!(should_clear_registered(&mk(http::StatusCode::FORBIDDEN)));
        assert!(!should_clear_registered(&mk(
            http::StatusCode::TOO_MANY_REQUESTS
        )));
        assert!(!should_clear_registered(&mk(http::StatusCode::BAD_REQUEST)));
        assert!(!should_clear_registered(&mk(
            http::StatusCode::REQUEST_TIMEOUT
        )));
        assert!(!should_clear_registered(&mk(http::StatusCode::NOT_FOUND)));
        assert!(!should_clear_registered(&mk(
            http::StatusCode::INTERNAL_SERVER_ERROR
        )));
    }

    /// Builds a minimal RFC 1035 DNS answer response for `query` returning `ip`.
    fn build_dns_answer(query: &[u8], ip: IpAddr, truncated: bool) -> Vec<u8> {
        let mut resp = Vec::new();
        resp.extend_from_slice(&query[0..2]); // txid
        let flags: u16 = 0x8180 | if truncated { 0x0200 } else { 0 };
        resp.extend_from_slice(&flags.to_be_bytes());
        resp.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
        resp.extend_from_slice(&(if truncated { 0u16 } else { 1u16 }).to_be_bytes()); // ANCOUNT
        resp.extend_from_slice(&[0, 0, 0, 0]);
        // Echo question section verbatim.
        resp.extend_from_slice(&query[12..]);
        if !truncated {
            // Compression pointer back to QNAME at offset 12 (0xC00C).
            resp.extend_from_slice(&[0xc0, 0x0c]);
            match ip {
                IpAddr::V4(v4) => {
                    resp.extend_from_slice(&1u16.to_be_bytes()); // A
                    resp.extend_from_slice(&1u16.to_be_bytes()); // IN
                    resp.extend_from_slice(&60u32.to_be_bytes()); // TTL
                    resp.extend_from_slice(&4u16.to_be_bytes());
                    resp.extend_from_slice(&v4.octets());
                }
                IpAddr::V6(v6) => {
                    resp.extend_from_slice(&28u16.to_be_bytes()); // AAAA
                    resp.extend_from_slice(&1u16.to_be_bytes()); // IN
                    resp.extend_from_slice(&60u32.to_be_bytes()); // TTL
                    resp.extend_from_slice(&16u16.to_be_bytes());
                    resp.extend_from_slice(&v6.octets());
                }
            }
        }
        resp
    }

    /// Dialer whose `resolve()` panics: proves Exit Node DNS resolution NEVER
    /// leaks to the local resolver.
    struct NoLocalDnsDialer;
    #[async_trait::async_trait]
    impl Dialer for NoLocalDnsDialer {
        async fn connect_tcp(&self, _: &str, _: u16) -> Result<BoxStream> {
            bail!("unused")
        }
        async fn connect_tls(&self, _: &str, _: u16) -> Result<BoxStream> {
            bail!("unused")
        }
        async fn resolve(&self, host: &str) -> Result<Vec<IpAddr>> {
            panic!("Exit Node DNS leak: local Dialer::resolve({host}) was called!")
        }
        async fn bind_udp(&self) -> Result<tokio::net::UdpSocket> {
            bail!("unused")
        }
        async fn local_ipv4(&self) -> Option<IpAddr> {
            None
        }
    }

    #[tokio::test]
    async fn exit_node_resolves_dns_over_netstack_without_local_leak_and_supports_datagram() {
        // Spin up our node's netstack (100.64.0.1) wired to a mock exit-node
        // netstack hosting DNS at 1.1.1.1:53 and a Split DNS server at 10.0.0.53:53,
        // plus a UDP echo peer at 100.104.16.87:9000.
        let (node_cmd, node_cmd_rx) = mpsc::channel(16);
        let (to_node, node_in) = mpsc::channel(256);
        let (to_peer, mut peer_in) = mpsc::channel(256);
        let (open_tx, _) = watch::channel(Vec::new());
        let (gate_tx, gate_rx) = watch::channel(netstack::Gate::default());
        let (accepted_tx, _) = mpsc::channel(8);
        let serve_stats = Arc::new(netstack::ServeStats::default());
        let stop = CancellationToken::new();

        tokio::spawn(netstack::run(
            node_cmd_rx,
            node_in,
            to_peer,
            open_tx,
            netstack::Inbound {
                gate: gate_rx,
                accepted: accepted_tx,
                stats: serve_stats.clone(),
            },
            stop.clone(),
        ));
        node_cmd
            .send(netstack::Command::Addresses(vec![
                "100.64.0.1/32".parse().unwrap(),
            ]))
            .await
            .unwrap();

        // Lightweight smoltcp peer handling UDP port 53 on 1.1.1.1 and 10.0.0.53
        // AND UDP echo on 100.104.16.87:9000.
        let peer_stop = stop.clone();
        tokio::spawn(async move {
            use smoltcp::{
                iface::{Config, Interface, SocketSet},
                phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken},
                socket::udp,
                time::Instant as NetInstant,
                wire::{HardwareAddress, IpAddress, IpCidr, IpEndpoint},
            };
            use std::collections::VecDeque;

            struct Dev {
                rx: VecDeque<Vec<u8>>,
                tx: mpsc::Sender<Vec<u8>>,
            }
            struct Rx(Vec<u8>);
            struct Tx(mpsc::OwnedPermit<Vec<u8>>);
            impl RxToken for Rx {
                fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
                    f(&self.0)
                }
            }
            impl TxToken for Tx {
                fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
                    let mut b = vec![0; len];
                    let r = f(&mut b);
                    self.0.send(b);
                    r
                }
            }
            impl Device for Dev {
                type RxToken<'a> = Rx;
                type TxToken<'a> = Tx;
                fn receive(&mut self, _: NetInstant) -> Option<(Rx, Tx)> {
                    let p = self.rx.pop_front()?;
                    let permit = self.tx.clone().try_reserve_owned().ok()?;
                    Some((Rx(p), Tx(permit)))
                }
                fn transmit(&mut self, _: NetInstant) -> Option<Tx> {
                    self.tx.clone().try_reserve_owned().ok().map(Tx)
                }
                fn capabilities(&self) -> DeviceCapabilities {
                    let mut c = DeviceCapabilities::default();
                    c.medium = Medium::Ip;
                    c.max_transmission_unit = netstack::MTU;
                    c
                }
            }

            let mut dev = Dev {
                rx: VecDeque::new(),
                tx: to_node,
            };
            let started = tokio::time::Instant::now();
            let now = || NetInstant::from_millis(started.elapsed().as_millis() as i64);
            let mut iface = Interface::new(Config::new(HardwareAddress::Ip), &mut dev, now());
            iface.update_ip_addrs(|list| {
                list.push(IpCidr::new(IpAddress::v4(1, 1, 1, 1), 32))
                    .unwrap();
                list.push(IpCidr::new(IpAddress::v4(100, 104, 16, 87), 32))
                    .unwrap();
            });
            let _ = iface
                .routes_mut()
                .add_default_ipv4_route(smoltcp::wire::Ipv4Address::new(1, 1, 1, 1));
            let mut sockets = SocketSet::new(vec![]);
            let mk_udp = || {
                udp::Socket::new(
                    udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 16], vec![0; 16384]),
                    udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 16], vec![0; 16384]),
                )
            };
            let mut dns_exit = mk_udp();
            dns_exit
                .bind(IpEndpoint::new(IpAddress::v4(1, 1, 1, 1), 53))
                .unwrap();
            let h_exit = sockets.add(dns_exit);
            let mut dns_split = mk_udp();
            dns_split
                .bind(IpEndpoint::new(IpAddress::v4(100, 104, 16, 87), 53))
                .unwrap();
            let h_split = sockets.add(dns_split);
            let mut udp_echo = mk_udp();
            udp_echo
                .bind(IpEndpoint::new(IpAddress::v4(100, 104, 16, 87), 9000))
                .unwrap();
            let h_echo = sockets.add(udp_echo);

            loop {
                tokio::select! {
                    _ = peer_stop.cancelled() => return,
                    pkt = peer_in.recv() => {
                        let Some(pkt) = pkt else { return };
                        dev.rx.push_back(pkt);
                        while let Ok(p) = peer_in.try_recv() {
                            dev.rx.push_back(p);
                        }
                    }
                    _ = tokio::time::sleep(Duration::from_millis(5)) => {}
                }
                iface.poll(now(), &mut dev, &mut sockets);
                for (handle, answer_ip) in [
                    (h_exit, "93.184.216.34".parse::<IpAddr>().unwrap()),
                    (h_split, "10.20.30.40".parse::<IpAddr>().unwrap()),
                ] {
                    let sock = sockets.get_mut::<udp::Socket>(handle);
                    while sock.can_recv() {
                        if let Ok((data, meta)) = sock.recv() {
                            let resp = build_dns_answer(data, answer_ip, false);
                            let _ = sock.send_slice(&resp, meta);
                        }
                    }
                }
                let echo = sockets.get_mut::<udp::Socket>(h_echo);
                while echo.can_recv() {
                    if let Ok((data, meta)) = echo.recv() {
                        let payload = data.to_vec();
                        let _ = echo.send_slice(&payload, meta);
                    }
                }
                iface.poll(now(), &mut dev, &mut sockets);
            }
        });

        let mut map = netmap();
        map.me = Some(tailcfg::Node {
            id: 99,
            name: "me.tail.ts.net.".into(),
            addresses: vec!["100.64.0.1/32".parse().unwrap()],
            ..Default::default()
        });
        map.dns_config = Some(tailcfg::DnsConfig {
            routes: BTreeMap::from([(
                "corp.internal".into(),
                vec![tailcfg::DnsResolver {
                    addr: "100.104.16.87".into(),
                    bootstrap_resolution: vec![],
                }],
            )]),
            ..Default::default()
        });
        let opts = options(Some("exit"), true);
        let routes = map.routes(&opts, 2);
        let (routes_tx, _) = watch::channel(routes);
        let (ready_tx, _) = watch::channel(Some("me.tail.ts.net".to_owned()));
        let (node_key_tx, _) = watch::channel(Private::generate());
        let (_endpoints_tx, endpoints_rx) = watch::channel(Vec::new());
        let (network_tx, _) = watch::channel(0u64);
        let (_home_tx, home_rx) = watch::channel(0u64);

        let node = Node {
            inner: Arc::new(Inner {
                options: opts,
                dialer: Arc::new(NoLocalDnsDialer),
                netmap: Mutex::new(map),
                routes: routes_tx,
                ready: ready_tx,
                stack: netstack::Handle { commands: node_cmd },
                node_key: node_key_tx,
                disco: Private::generate(),
                endpoints: endpoints_rx,
                paths: Default::default(),
                network: network_tx,
                home_unhealthy: home_rx,
                lifecycle: Mutex::new(("running", None)),
                gate: gate_tx,
                serve_stats,
                published: Mutex::new(None),
            }),
        };

        // 1. Non-tailnet domain resolves through exit node (1.1.1.1:53) via netstack,
        //    NEVER calling NoLocalDnsDialer::resolve().
        let public_ip = node.resolve_target_ip("example.com").await.unwrap();
        assert_eq!(public_ip, "93.184.216.34".parse::<IpAddr>().unwrap());

        // 2. Split DNS domain resolves through its designated route resolver (10.0.0.53:53).
        let corp_ip = node.resolve_target_ip("db.corp.internal").await.unwrap();
        assert_eq!(corp_ip, "10.20.30.40".parse::<IpAddr>().unwrap());

        // 3. Node::datagram implements clyntis_protocol::Datagram end-to-end.
        let target = Target::new("pi5", 9000).unwrap();
        let dg = node.datagram(target.clone()).await.unwrap();
        dg.send(&target, b"hello-udp").await.unwrap();
        let (src, reply) = tokio::time::timeout(Duration::from_secs(3), dg.recv())
            .await
            .expect("TailscaleDatagram recv timed out")
            .unwrap();
        assert_eq!(src, target);
        assert_eq!(reply, b"hello-udp");

        stop.cancel();
    }

    /// Full mock Noise + HTTP/2 control server to test `session()` key expiry
    /// rotation, `HTTP 429` vs `HTTP 401` handling, plain `http://` custom
    /// port/path Headscale transport, and `MapResponse.PingRequest`.
    #[tokio::test]
    async fn session_handles_key_rotation_429_preservation_and_ping_request() {
        use base64::Engine;
        use blake2::{Blake2s256, Digest};
        use chacha20poly1305::{
            ChaCha20Poly1305, KeyInit,
            aead::{Aead, Payload},
        };
        use std::collections::VecDeque;

        // Minimal server-side Noise_IK responder matching `noise.rs`.
        fn noise_server_handshake(
            control: &Private,
            init: &[u8],
            version: u16,
        ) -> (Vec<u8>, [u8; 32], [u8; 32]) {
            let mut h: [u8; 32] = Blake2s256::digest(b"Noise_IK_25519_ChaChaPoly_BLAKE2s").into();
            let mut ck = h;
            let mix_hash = |h: &mut [u8; 32], data: &[u8]| {
                let mut hasher = Blake2s256::new();
                hasher.update(*h);
                hasher.update(data);
                *h = hasher.finalize().into();
            };
            let mix_dh = |ck: &mut [u8; 32], priv_k: &Private, pub_k: &Public| -> [u8; 32] {
                let shared = priv_k.dh(pub_k).unwrap();
                let (_, hkdf) = hkdf::SimpleHkdf::<Blake2s256>::extract(Some(ck), &shared);
                let mut out = [0u8; 64];
                hkdf.expand(&[], &mut out).unwrap();
                ck.copy_from_slice(&out[..32]);
                out[32..].try_into().unwrap()
            };
            mix_hash(
                &mut h,
                format!("Tailscale Control Protocol v{version}").as_bytes(),
            );
            mix_hash(&mut h, &control.public().0);
            let eph = Public(init[5..37].try_into().unwrap());
            mix_hash(&mut h, &eph.0);
            let k = mix_dh(&mut ck, control, &eph);
            let machine = Public(
                ChaCha20Poly1305::new((&k).into())
                    .decrypt(
                        &[0u8; 12].into(),
                        Payload {
                            msg: &init[37..85],
                            aad: &h,
                        },
                    )
                    .unwrap()
                    .try_into()
                    .unwrap(),
            );
            mix_hash(&mut h, &init[37..85]);
            let k = mix_dh(&mut ck, control, &machine);
            ChaCha20Poly1305::new((&k).into())
                .decrypt(
                    &[0u8; 12].into(),
                    Payload {
                        msg: &init[85..],
                        aad: &h,
                    },
                )
                .unwrap();
            mix_hash(&mut h, &init[85..]);
            let srv_eph = Private::generate();
            let mut out = vec![2u8, 0, 48];
            out.extend_from_slice(&srv_eph.public().0);
            mix_hash(&mut h, &srv_eph.public().0);
            let _ = mix_dh(&mut ck, &srv_eph, &eph);
            let k = mix_dh(&mut ck, &srv_eph, &machine);
            let tag = ChaCha20Poly1305::new((&k).into())
                .encrypt(&[0u8; 12].into(), Payload { msg: &[], aad: &h })
                .unwrap();
            out.extend_from_slice(&tag);
            let (_, hkdf) = hkdf::SimpleHkdf::<Blake2s256>::extract(Some(&ck), &[]);
            let mut split = [0u8; 64];
            hkdf.expand(&[], &mut split).unwrap();
            let rx: [u8; 32] = split[..32].try_into().unwrap();
            let tx: [u8; 32] = split[32..].try_into().unwrap();
            (out, tx, rx)
        }

        fn bridge_noise(
            stream: tokio::io::DuplexStream,
            tx_key: [u8; 32],
            rx_key: [u8; 32],
        ) -> tokio::io::DuplexStream {
            let (local, remote) = tokio::io::duplex(256 * 1024);
            let (mut reader, mut writer) = tokio::io::split(stream);
            let (mut pipe_read, mut pipe_write) = tokio::io::split(remote);
            let rx = ChaCha20Poly1305::new((&rx_key).into());
            let tx = ChaCha20Poly1305::new((&tx_key).into());
            tokio::spawn(async move {
                let mut nonce = 0u64;
                let mut pending = Vec::new();
                let mut buf = [0u8; 4096];
                loop {
                    while pending.len() >= 3 {
                        let len = u16::from_be_bytes([pending[1], pending[2]]) as usize;
                        if pending.len() < 3 + len {
                            break;
                        }
                        let mut n = [0u8; 12];
                        n[4..].copy_from_slice(&nonce.to_be_bytes());
                        nonce += 1;
                        let plain = rx.decrypt(&n.into(), &pending[3..3 + len]).unwrap();
                        pending.drain(..3 + len);
                        if pipe_write.write_all(&plain).await.is_err() {
                            return;
                        }
                    }
                    let Ok(n) = reader.read(&mut buf).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    pending.extend_from_slice(&buf[..n]);
                }
            });
            tokio::spawn(async move {
                let mut nonce = 0u64;
                let mut buf = vec![0u8; 4000];
                loop {
                    let Ok(n) = pipe_read.read(&mut buf).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    let mut nn = [0u8; 12];
                    nn[4..].copy_from_slice(&nonce.to_be_bytes());
                    nonce += 1;
                    let sealed = tx.encrypt(&nn.into(), &buf[..n]).unwrap();
                    let mut out = vec![4u8];
                    out.extend_from_slice(&(sealed.len() as u16).to_be_bytes());
                    out.extend_from_slice(&sealed);
                    if writer.write_all(&out).await.is_err() {
                        return;
                    }
                    let _ = writer.flush().await;
                }
            });
            local
        }

        enum Scenario {
            MapStatus(http::StatusCode),
            RegisterExpiredThenOk,
            MapNodeExpiredAndPing(Arc<std::sync::atomic::AtomicBool>),
        }

        struct MockControlDialer {
            streams: Mutex<VecDeque<tokio::io::DuplexStream>>,
        }
        #[async_trait::async_trait]
        impl Dialer for MockControlDialer {
            async fn connect_tcp(&self, _host: &str, _port: u16) -> Result<BoxStream> {
                Ok(Box::new(
                    self.streams
                        .lock()
                        .unwrap()
                        .pop_front()
                        .context("no mock TCP stream")?,
                ))
            }
            async fn connect_tls(&self, _: &str, _: u16) -> Result<BoxStream> {
                bail!("plain http:// Headscale test must not use TLS")
            }
            async fn resolve(&self, _: &str) -> Result<Vec<IpAddr>> {
                Ok(vec![])
            }
            async fn bind_udp(&self) -> Result<tokio::net::UdpSocket> {
                bail!("unused")
            }
            async fn local_ipv4(&self) -> Option<IpAddr> {
                None
            }
        }

        async fn run_scenario(
            scenario: Scenario,
            initial_registered: bool,
        ) -> (Result<()>, State, Public, Public, Vec<serde_json::Value>) {
            let control_key = Private::generate();
            let dir = std::env::temp_dir().join(format!("ts-sess-{}", rand::random::<u64>()));
            let state_path = dir.join("state.json");
            let mut state = State::load_or_create(&state_path).unwrap();
            state.registered = initial_registered;
            state.save(&state_path).unwrap();
            let initial_node_pub = state.node.public();

            let (key_c, mut key_s) = tokio::io::duplex(64 * 1024);
            let (ts_c, mut ts_s) = tokio::io::duplex(256 * 1024);
            let mut streams = VecDeque::from([key_c, ts_c]);

            let ping_hit = match &scenario {
                Scenario::MapNodeExpiredAndPing(flag) => {
                    let (ping_c, mut ping_s) = tokio::io::duplex(16 * 1024);
                    streams.push_back(ping_c);
                    let flag = flag.clone();
                    tokio::spawn(async move {
                        let mut req = Vec::new();
                        while !req.ends_with(b"\r\n\r\n") {
                            let mut b = [0u8; 1];
                            if ping_s.read_exact(&mut b).await.is_err() {
                                return;
                            }
                            req.push(b[0]);
                        }
                        let text = String::from_utf8_lossy(&req);
                        if text.starts_with("GET /ping-cb HTTP/1.1")
                            && text.contains("Host: hs.local:8080")
                        {
                            flag.store(true, Ordering::SeqCst);
                        }
                        let _ = ping_s
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                            .await;
                    });
                    Some(())
                }
                _ => None,
            };
            let _ = ping_hit;

            let dialer = Arc::new(MockControlDialer {
                streams: Mutex::new(streams),
            });
            let seen_registers = Arc::new(Mutex::new(Vec::<serde_json::Value>::new()));
            let seen_registers_srv = seen_registers.clone();

            let srv_control_key = control_key.clone();
            let server_task = tokio::spawn(async move {
                // 1. Handle GET /hs/key?v=115
                let mut req = Vec::new();
                while !req.ends_with(b"\r\n\r\n") {
                    let mut b = [0u8; 1];
                    key_s.read_exact(&mut b).await.unwrap();
                    req.push(b[0]);
                }
                let text = String::from_utf8_lossy(&req);
                assert!(text.starts_with("GET /hs/key?v=115 HTTP/1.1"), "{text}");
                assert!(text.contains("Host: hs.local:8080\r\n"), "{text}");
                let body = format!(r#"{{"publicKey":"{}"}}"#, srv_control_key.public().node());
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{}",
                    body.len(),
                    body
                );
                key_s.write_all(resp.as_bytes()).await.unwrap();
                drop(key_s);

                // 2. Handle POST /hs/ts2021 Upgrade
                let mut req = Vec::new();
                while !req.ends_with(b"\r\n\r\n") {
                    let mut b = [0u8; 1];
                    ts_s.read_exact(&mut b).await.unwrap();
                    req.push(b[0]);
                }
                let text = String::from_utf8_lossy(&req);
                assert!(text.starts_with("POST /hs/ts2021 HTTP/1.1"), "{text}");
                assert!(text.contains("Host: hs.local:8080\r\n"), "{text}");
                let hs_b64 = text
                    .lines()
                    .find_map(|l| l.strip_prefix("X-Tailscale-Handshake: "))
                    .unwrap()
                    .trim();
                let init = base64::engine::general_purpose::STANDARD
                    .decode(hs_b64)
                    .unwrap();
                let (resp_bytes, tx_k, rx_k) =
                    noise_server_handshake(&srv_control_key, &init, CAPABILITY_VERSION);
                ts_s.write_all(
                    b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: tailscale-control-protocol\r\nConnection: upgrade\r\n\r\n",
                )
                .await
                .unwrap();
                ts_s.write_all(&resp_bytes).await.unwrap();
                ts_s.flush().await.unwrap();

                let h2_io = bridge_noise(ts_s, tx_k, rx_k);
                let mut h2_srv = h2::server::handshake(h2_io).await.unwrap();

                match scenario {
                    Scenario::MapStatus(status) => {
                        let (req, mut respond) = h2_srv.accept().await.unwrap().unwrap();
                        assert_eq!(req.uri().path(), "/machine/map");
                        let resp = http::Response::builder().status(status).body(()).unwrap();
                        respond.send_response(resp, true).unwrap();
                        while h2_srv.accept().await.is_some() {}
                    }
                    Scenario::RegisterExpiredThenOk => {
                        // First register: return NodeKeyExpired: true
                        let (req, mut respond) = h2_srv.accept().await.unwrap().unwrap();
                        assert_eq!(req.uri().path(), "/machine/register");
                        let mut body_rx = req.into_body();
                        let mut bytes = Vec::new();
                        while let Some(chunk) = body_rx.data().await {
                            bytes.extend_from_slice(&chunk.unwrap());
                        }
                        seen_registers_srv
                            .lock()
                            .unwrap()
                            .push(serde_json::from_slice(&bytes).unwrap());
                        let mut s = respond
                            .send_response(http::Response::new(()), false)
                            .unwrap();
                        s.send_data(
                            bytes::Bytes::from_static(
                                br#"{"NodeKeyExpired":true,"MachineAuthorized":false}"#,
                            ),
                            true,
                        )
                        .unwrap();

                        // Second register: should carry rotated NodeKey + OldNodeKey
                        let (req, mut respond) = h2_srv.accept().await.unwrap().unwrap();
                        assert_eq!(req.uri().path(), "/machine/register");
                        let mut body_rx = req.into_body();
                        let mut bytes = Vec::new();
                        while let Some(chunk) = body_rx.data().await {
                            bytes.extend_from_slice(&chunk.unwrap());
                        }
                        seen_registers_srv
                            .lock()
                            .unwrap()
                            .push(serde_json::from_slice(&bytes).unwrap());
                        let mut s = respond
                            .send_response(http::Response::new(()), false)
                            .unwrap();
                        s.send_data(
                            bytes::Bytes::from_static(
                                br#"{"NodeKeyExpired":false,"MachineAuthorized":true}"#,
                            ),
                            true,
                        )
                        .unwrap();

                        // Map stream ends cleanly after register succeeds
                        if let Some(Ok((_req, mut respond))) = h2_srv.accept().await {
                            respond
                                .send_response(http::Response::new(()), true)
                                .unwrap();
                        }
                        while h2_srv.accept().await.is_some() {}
                    }
                    Scenario::MapNodeExpiredAndPing(_) => {
                        let (req, mut respond) = h2_srv.accept().await.unwrap().unwrap();
                        assert_eq!(req.uri().path(), "/machine/map");
                        let mut s = respond
                            .send_response(http::Response::new(()), false)
                            .unwrap();
                        // Send plain JSON (uncompressed!) MapResponse with PingRequest + Node.Expired=true
                        let payload = format!(
                            r#"{{"PingRequest":{{"URL":"http://hs.local:8080/ping-cb"}},"Node":{{"ID":1,"Name":"me.ts.net.","Key":"{}","Expired":true,"Addresses":["100.64.0.1/32"]}}}}"#,
                            initial_node_pub.node()
                        );
                        let mut frame = (payload.len() as u32).to_le_bytes().to_vec();
                        frame.extend_from_slice(payload.as_bytes());
                        s.send_data(bytes::Bytes::from(frame), true).unwrap();
                        while h2_srv.accept().await.is_some() {}
                    }
                }
            });

            let (cmd_tx, _cmd_rx) = mpsc::channel(8);
            let (routes_tx, _) = watch::channel(Routes::default());
            let (ready_tx, _) = watch::channel(None);
            let (node_key_tx, node_key_rx) = watch::channel(state.node.clone());
            let (_ep_tx, ep_rx) = watch::channel(Vec::new());
            let (net_tx, _) = watch::channel(0u64);
            let (_hu_tx, hu_rx) = watch::channel(0u64);
            let (gate_tx, _) = watch::channel(netstack::Gate::default());
            let mut opts = options(None, true);
            opts.control_url = "http://hs.local:8080/hs".into();
            opts.auth_key = Some("tskey-auth-test".into());
            opts.state_path = state_path.clone();

            let inner = Arc::new(Inner {
                options: opts,
                dialer,
                netmap: Mutex::new(NetMap::default()),
                routes: routes_tx,
                ready: ready_tx,
                stack: netstack::Handle { commands: cmd_tx },
                node_key: node_key_tx,
                disco: Private::generate(),
                endpoints: ep_rx,
                paths: Default::default(),
                network: net_tx,
                home_unhealthy: hu_rx,
                lifecycle: Mutex::new(("connecting", None)),
                gate: gate_tx,
                serve_stats: Arc::new(netstack::ServeStats::default()),
                published: Mutex::new(None),
            });

            let mut remeasure = false;
            let res = session(&inner, &mut state, &mut remeasure).await;
            server_task.abort();
            let reloaded = State::load_or_create(&state_path).unwrap();
            let watched_pub = node_key_rx.borrow().public();
            let _ = std::fs::remove_dir_all(dir);
            let regs = seen_registers.lock().unwrap().clone();
            (res, reloaded, initial_node_pub, watched_pub, regs)
        }

        // Case 1: HTTP 429 on /machine/map preserves `state.registered == true`.
        let (res, reloaded, _, _, _) = run_scenario(
            Scenario::MapStatus(http::StatusCode::TOO_MANY_REQUESTS),
            true,
        )
        .await;
        let err = format!("{:#}", res.unwrap_err());
        assert!(err.contains("429"), "expected HTTP 429 error, got: {err}");
        assert!(
            reloaded.registered,
            "HTTP 429 must NOT wipe state.registered"
        );

        // Case 2: HTTP 401 on /machine/map clears `state.registered == false`.
        let (res, reloaded, _, _, _) =
            run_scenario(Scenario::MapStatus(http::StatusCode::UNAUTHORIZED), true).await;
        let err = format!("{:#}", res.unwrap_err());
        assert!(err.contains("401"), "expected HTTP 401 error, got: {err}");
        assert!(!reloaded.registered, "HTTP 401 must clear state.registered");

        // Case 3: RegisterResponse.NodeKeyExpired rotates node_key and sends OldNodeKey.
        let (_res, reloaded, initial_pub, watched_pub, regs) =
            run_scenario(Scenario::RegisterExpiredThenOk, false).await;
        assert_eq!(regs.len(), 2);
        assert_eq!(regs[0]["NodeKey"], initial_pub.node());
        assert_eq!(regs[1]["OldNodeKey"], initial_pub.node());
        assert_ne!(regs[1]["NodeKey"], initial_pub.node());
        assert_eq!(reloaded.node.public().node(), regs[1]["NodeKey"]);
        assert_eq!(watched_pub, reloaded.node.public());
        assert!(reloaded.registered);
        assert_eq!(reloaded.old_node_key, None);

        // Case 4: MapResponse.Node.Expired rotates node_key + PingRequest executes non-blocking.
        let ping_hit = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (res, reloaded, initial_pub, watched_pub, _) =
            run_scenario(Scenario::MapNodeExpiredAndPing(ping_hit.clone()), true).await;
        assert!(res.is_err());
        assert_ne!(reloaded.node.public(), initial_pub);
        assert_eq!(reloaded.old_node_key, Some(initial_pub));
        assert!(!reloaded.registered);
        assert_eq!(watched_pub, reloaded.node.public());
        tokio::time::timeout(Duration::from_secs(2), async {
            while !ping_hit.load(Ordering::SeqCst) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("MapResponse.PingRequest callback was not invoked");
    }

    #[tokio::test]
    async fn choose_home_bounds_concurrent_derp_probes_and_picks_fastest() {
        use std::sync::atomic::AtomicUsize;

        struct ProbeDialer {
            active: AtomicUsize,
            max_active: AtomicUsize,
        }
        #[async_trait::async_trait]
        impl Dialer for ProbeDialer {
            async fn connect_tcp(&self, _: &str, _: u16) -> Result<BoxStream> {
                bail!("unused")
            }
            async fn connect_tls(&self, host: &str, _: u16) -> Result<BoxStream> {
                let cur = self.active.fetch_add(1, Ordering::SeqCst) + 1;
                self.max_active.fetch_max(cur, Ordering::SeqCst);
                let delay_ms = if host == "r3.example" { 5 } else { 30 };
                tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                self.active.fetch_sub(1, Ordering::SeqCst);
                let (a, _b) = tokio::io::duplex(64);
                Ok(Box::new(a))
            }
            async fn resolve(&self, _: &str) -> Result<Vec<IpAddr>> {
                Ok(vec![])
            }
            async fn bind_udp(&self) -> Result<tokio::net::UdpSocket> {
                bail!("unused")
            }
            async fn local_ipv4(&self) -> Option<IpAddr> {
                None
            }
        }

        let mut regions = std::collections::BTreeMap::new();
        for id in 1..=10u32 {
            regions.insert(
                id.to_string(),
                tailcfg::DerpRegion {
                    region_id: id,
                    region_code: format!("r{id}"),
                    avoid: false,
                    no_measure_no_home: false,
                    nodes: vec![tailcfg::DerpNode {
                        name: format!("n{id}"),
                        host_name: format!("r{id}.example"),
                        ipv4: String::new(),
                        ipv6: String::new(),
                        stun_port: 0,
                        stun_only: false,
                        derp_port: 443,
                    }],
                },
            );
        }
        let derp = DerpMap { regions };
        let probe_dialer = Arc::new(ProbeDialer {
            active: AtomicUsize::new(0),
            max_active: AtomicUsize::new(0),
        });
        let dialer: Arc<dyn Dialer> = probe_dialer.clone();
        let chosen = choose_home(&dialer, &derp, None).await;
        assert_eq!(chosen, Some(3));
        assert!(
            probe_dialer.max_active.load(Ordering::SeqCst) <= 4,
            "concurrent probes exceeded 4: {}",
            probe_dialer.max_active.load(Ordering::SeqCst)
        );
    }
}
