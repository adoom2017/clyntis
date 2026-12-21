//! The node: logs in, follows the network map, opens TCP connections to
//! tailnet addresses and MagicDNS names, and forwards its `serve` ports to
//! services on this device.
use crate::{
    Dialer,
    control::{Control, ServerUrl},
    key::{NodeKey, Private, State},
    magic::{self, Peer, Routes},
    netstack,
    tailcfg::{
        self, CAPABILITY_VERSION, DerpMap, Hostinfo, MapRequest, MapResponse, NetInfo,
        RegisterAuth, RegisterRequest,
    },
};
use anyhow::{Context, Result, bail};
use clyntis_protocol::BoxStream;
use ipnet::IpNet;
use std::{
    collections::BTreeMap,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::PathBuf,
    sync::{Arc, Mutex, atomic::Ordering},
    time::Duration,
};
use tokio::sync::{mpsc, watch};
use tokio_util::sync::CancellationToken;

/// Watchdog timeout for the control map-poll stream: the server sends
/// `KeepAlive` roughly every 60 s, so 150 s of silence indicates a dead link.
const MAP_WATCHDOG_TIMEOUT: Duration = Duration::from_secs(150);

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
        if let Some(peers) = map.peers {
            self.peers = peers.into_iter().map(|p| (p.id, p)).collect();
        }
        for peer in map.peers_changed {
            self.peers.insert(peer.id, peer);
        }
        for id in map.peers_removed {
            self.peers.remove(&id);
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
                if let Some(endpoints) = patch.endpoints {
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
        let (endpoints, endpoints_rx) = watch::channel(Vec::new());
        let paths = magic::Paths::default();
        let (network, network_rx) = watch::channel(0u64);
        let (home_unhealthy, home_unhealthy_rx) = watch::channel(0u64);
        let direct_udp = options.direct_udp;
        tokio::spawn(magic::run(
            state.node.clone(),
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

    /// The tailnet address for a peer's MagicDNS name (full or short).
    pub fn resolve(&self, name: &str) -> Option<IpAddr> {
        let netmap = self.inner.netmap.lock().unwrap();
        let node = netmap.find(name)?;
        node.addresses
            .iter()
            .map(|a| a.addr())
            .find(IpAddr::is_ipv4)
            .or_else(|| node.addresses.first().map(|a| a.addr()))
    }

    /// Whether this node routes `ip` (a peer, an accepted subnet route, or
    /// anything through the exit node).
    pub fn routes(&self, ip: IpAddr) -> bool {
        self.inner.routes.borrow().lookup(ip).is_some()
    }

    pub async fn dial(&self, host: &str, port: u16) -> Result<BoxStream> {
        self.wait_ready().await?;
        let ip = match host.parse::<IpAddr>() {
            Ok(ip) => ip,
            Err(_) => match self.resolve(host) {
                Some(ip) => ip,
                None if self.inner.options.exit_node.is_some() => self
                    .inner
                    .dialer
                    .resolve(host)
                    .await?
                    .into_iter()
                    .find(|ip| self.routes(*ip))
                    .with_context(|| format!("{host} has no address routed by the exit node"))?,
                None => bail!("{host} is not a node in this tailnet"),
            },
        };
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
            let (dialer, id) = (dialer.clone(), region.region_id);
            probes.spawn(async move {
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
        let auth_key = options
            .auth_key
            .clone()
            .filter(|k| !k.is_empty())
            .context("auth-key is required to join the tailnet")?;
        let response = control
            .register(&RegisterRequest {
                version: CAPABILITY_VERSION,
                node_key: NodeKey(state.node.public()),
                old_node_key: NodeKey(Default::default()),
                auth: Some(RegisterAuth { auth_key }),
                hostinfo: hostinfo(options, state.home_derp),
                ephemeral: options.ephemeral,
            })
            .await?;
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
        state.save(&options.state_path)?;
        tracing::info!(proxy = %options.name, "Tailscale node registered");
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
        // The node key is unknown or expired (an ephemeral node removed while
        // offline, a key expiry): log in again with the auth key.
        Err(error) if format!("{error:#}").contains("HTTP 4") => {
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
        let map = tokio::select! {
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
        if map.keep_alive
            && map.node.is_none()
            && map.derp_map.is_none()
            && map.peers.is_none()
            && map.peers_changed.is_empty()
            && map.peers_removed.is_empty()
            && map.peers_changed_patch.is_empty()
            && map.online_change.is_empty()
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
        if let Some(me) = &me
            && me.key != state.node.public()
        {
            bail!("control server returned another node key");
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
}
