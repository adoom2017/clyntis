//! Moves IP packets between the netstack and peers: WireGuard (boringtun)
//! per peer, sent over a direct UDP path when disco finds one, otherwise
//! relayed through each peer's home DERP region.
use crate::{
    Dialer, derp,
    disco::{self, Message, stun},
    key::{Private, Public},
    tailcfg::{DerpMap, ENDPOINT_LOCAL, ENDPOINT_STUN},
};
use boringtun::noise::{Tunn, TunnResult};
use ipnet::IpNet;
use std::{
    collections::{HashMap, VecDeque},
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::{
    net::UdpSocket,
    sync::{mpsc, watch},
    time::Instant,
};
use tokio_util::sync::CancellationToken;

const BUFFER: usize = 65536 + 256;
const PENDING_PER_REGION: usize = 64;
/// magicsock's timings: a direct path is trusted for 6.5 s after a pong,
/// refreshed by heartbeats every 3 s while the peer is in use.
const TRUST: Duration = Duration::from_millis(6500);
const HEARTBEAT: Duration = Duration::from_secs(3);
/// A peer is in use while a connection to it is open, and this long after
/// our last packet to it. magicsock's 45 s made a url-test probe every 30 s
/// keep heartbeats and discovery running all night.
const LINGER: Duration = Duration::from_secs(10);
const DISCOVERY: Duration = Duration::from_secs(5);
const PING_TIMEOUT: Duration = Duration::from_secs(5);
const STUN_INTERVAL: Duration = Duration::from_secs(23);
/// STUN interval while no peer is in use: our endpoints matter only once a
/// connection starts, which refreshes them first if they are stale.
const STUN_IDLE: Duration = Duration::from_secs(300);
/// WireGuard timers while a peer is in use, and while none is.
const TICK: Duration = Duration::from_millis(250);
const IDLE_TICK: Duration = Duration::from_secs(5);
/// Wait after a failed DERP connection, doubling per failure up to the
/// maximum: without a network every region was retried every 5 s, each with
/// fresh DNS lookups. A network change retries at once.
const DERP_RETRY: Duration = Duration::from_secs(5);
const DERP_RETRY_MAX: Duration = Duration::from_secs(60);
const MAX_ENDPOINTS: usize = 8;
const PONG_RATE_WINDOW: Duration = Duration::from_secs(1);
const MAX_PONGS_PER_WINDOW: u32 = 10;
/// Consecutive home DERP region failures before asking control to re-measure home DERP.
const HOME_FAILURES_REMEASURE: u32 = 3;
/// DERP-relayed pongs report this as the source (tailcfg.DerpMagicIP).
const DERP_MAGIC_IP: Ipv4Addr = Ipv4Addr::new(127, 3, 3, 40);

/// A peer reachable for the destinations in its routes.
#[derive(Clone, Debug)]
pub struct Peer {
    pub key: Public,
    pub region: u32,
    pub disco: Public,
    pub endpoints: Vec<SocketAddr>,
}

/// What the router needs from the network map.
#[derive(Clone, Debug, Default)]
pub struct Routes {
    /// Longest prefix first.
    pub table: Vec<(IpNet, Peer)>,
    pub peers: HashMap<Public, Peer>,
    /// This node's own tailnet addresses, never accepted as a peer's source IP.
    pub local_ips: Vec<IpAddr>,
    pub derp: DerpMap,
    pub home: u32,
}
impl Routes {
    pub fn lookup(&self, ip: IpAddr) -> Option<&Peer> {
        self.table
            .iter()
            .find(|(net, _)| net.contains(&ip))
            .map(|(_, peer)| peer)
    }
}

/// Our UDP candidates for peers, with their tailcfg endpoint types.
pub type Endpoints = Vec<(SocketAddr, u8)>;

/// How a peer is currently reached, for status displays.
#[derive(Clone, Debug, Default, serde::Serialize)]
pub struct PathStatus {
    /// The trusted direct UDP path, if any.
    pub direct: Option<SocketAddr>,
    pub rtt_ms: Option<u64>,
    /// Traffic in the last 45 s.
    pub active: bool,
}
pub type Paths = Arc<std::sync::Mutex<HashMap<Public, PathStatus>>>;

enum Region {
    Connecting(VecDeque<(Public, Vec<u8>)>),
    Up(derp::Link),
}

struct Path {
    addr: SocketAddr,
    rtt: Duration,
    trusted_until: Instant,
}

#[derive(Default)]
struct PeerState {
    best: Option<Path>,
    pings: HashMap<[u8; 12], (SocketAddr, Instant)>,
    /// Candidates learned from call-me-maybe and incoming pings.
    learned: Vec<SocketAddr>,
    last_discovery: Option<Instant>,
    last_heartbeat: Option<Instant>,
    last_send: Option<Instant>,
    pong_window: Option<(Instant, u32)>,
}
impl PeerState {
    fn trusted(&self, now: Instant) -> Option<SocketAddr> {
        self.best
            .as_ref()
            .filter(|path| path.trusted_until > now)
            .map(|path| path.addr)
    }

    fn allow_pong(&mut self, now: Instant) -> bool {
        match &mut self.pong_window {
            Some((start, count)) if now.duration_since(*start) < PONG_RATE_WINDOW => {
                if *count >= MAX_PONGS_PER_WINDOW {
                    return false;
                }
                *count += 1;
                true
            }
            slot => {
                *slot = Some((now, 1));
                true
            }
        }
    }
}

fn is_valid_ping_target(ip: IpAddr, allow_loopback: bool) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            !v4.is_unspecified()
                && (allow_loopback || !v4.is_loopback())
                && !v4.is_multicast()
                && !v4.is_broadcast()
                && !v4.is_link_local()
        }
        IpAddr::V6(_) => false,
    }
}

/// Where a packet came from.
#[derive(Clone, Copy)]
enum Via {
    Udp(SocketAddr),
    Derp(Public),
}

/// Result of connecting a DERP region: `(region_id, link, next_node_index)`.
type LinkEvent = (u32, Option<derp::Link>, usize);

struct Router {
    key: Private,
    disco: Private,
    dialer: Arc<dyn Dialer>,
    routes: watch::Receiver<Routes>,
    /// Peer addresses with open netstack connections.
    open: watch::Receiver<Vec<IpAddr>>,
    regions: HashMap<u32, Region>,
    /// Regions whose last connection failed: when to retry, and the wait so far.
    derp_retry: HashMap<u32, (Instant, Duration)>,
    /// Next node index to try within each DERP region for failover rotation.
    derp_node_index: HashMap<u32, usize>,
    /// Consecutive home DERP failures; signals `home_unhealthy` once threshold hits.
    home_failures: u32,
    home_unhealthy: watch::Sender<u64>,
    tunnels: HashMap<Public, Tunn>,
    states: HashMap<Public, PeerState>,
    by_addr: HashMap<SocketAddr, Public>,
    next_index: u32,
    to_stack: mpsc::Sender<Vec<u8>>,
    derp_in: mpsc::Sender<(Public, Vec<u8>)>,
    links: mpsc::Sender<LinkEvent>,
    udp: Option<Arc<UdpSocket>>,
    udp_stop: CancellationToken,
    local_ip: Option<IpAddr>,
    stun_pending: HashMap<[u8; 12], Instant>,
    last_stun: Option<Instant>,
    /// Published STUN-mapped addresses, and those seen in the current round:
    /// NATs whose mapping varies by destination answer each server differently.
    stun_addrs: Vec<SocketAddr>,
    stun_round: Vec<SocketAddr>,
    endpoints: watch::Sender<Endpoints>,
    paths: Paths,
    ticks: u32,
    buf: Vec<u8>,
    allow_loopback: bool,
}

impl Router {
    fn tunnel(&mut self, peer: &Public) -> &mut Tunn {
        if !self.tunnels.contains_key(peer) {
            self.next_index = (self.next_index + 1) & 0x00ff_ffff;
            let tunnel = Tunn::new(
                self.key.0.clone(),
                x25519_dalek::PublicKey::from(peer.0),
                None,
                None,
                self.next_index,
                None,
            );
            self.tunnels.insert(*peer, tunnel);
        }
        self.tunnels.get_mut(peer).unwrap()
    }

    fn peer(&self, key: &Public) -> Option<Peer> {
        self.routes.borrow().peers.get(key).cloned()
    }

    fn send_udp(&self, addr: SocketAddr, packet: &[u8]) -> bool {
        self.udp
            .as_ref()
            .is_some_and(|udp| udp.try_send_to(packet, addr).is_ok())
    }

    /// Relays `packet` to `peer` through its home DERP region, connecting to
    /// the region first if needed.
    fn send_derp(&mut self, peer: &Public, packet: Vec<u8>) {
        let region = match self.routes.borrow().peers.get(peer) {
            Some(peer) if peer.region != 0 => peer.region,
            _ => {
                tracing::debug!(peer = ?peer, "Tailscale peer has no home DERP region; dropping packet");
                return;
            }
        };
        let waiting = self.derp_waiting(region);
        match self.regions.get_mut(&region) {
            Some(Region::Up(link)) if !link.is_closed() => {
                link.send(*peer, packet);
            }
            Some(Region::Connecting(queue)) => {
                if queue.len() < PENDING_PER_REGION {
                    queue.push_back((*peer, packet));
                }
            }
            _ if waiting => {
                tracing::debug!(
                    region,
                    "Tailscale DERP region failed recently; dropping packet"
                );
            }
            _ => {
                self.regions.insert(
                    region,
                    Region::Connecting(VecDeque::from([(*peer, packet)])),
                );
                self.connect(region);
            }
        }
    }

    /// Sends a WireGuard datagram over the trusted direct path, or DERP while
    /// discovery looks for one.
    fn send(&mut self, peer: &Public, datagram: Vec<u8>) {
        let now = Instant::now();
        let state = self.states.entry(*peer).or_default();
        state.last_send = Some(now);
        let (trusted, best) = (state.trusted(now), state.best.as_ref().map(|p| p.addr));
        if let Some(addr) = trusted
            && self.send_udp(addr, &datagram)
        {
            return;
        }
        // An untrusted best path may still work; send there too.
        if let Some(addr) = best {
            self.send_udp(addr, &datagram);
        }
        self.discover(peer, false);
        self.send_derp(peer, datagram);
    }

    fn send_disco(&mut self, peer: &Peer, via: Via, message: &Message) {
        if peer.disco.is_zero() {
            return;
        }
        let packet = disco::seal(&self.disco, &peer.disco, message);
        match via {
            Via::Udp(addr) => {
                self.send_udp(addr, &packet);
            }
            Via::Derp(key) => self.send_derp(&key, packet),
        }
    }

    fn ping(&mut self, peer: &Peer, addr: SocketAddr) {
        if self.udp.is_none()
            || addr.is_ipv6()
            || !is_valid_ping_target(addr.ip(), self.allow_loopback)
        {
            return;
        }
        let tx: [u8; 12] = rand::random();
        self.states
            .entry(peer.key)
            .or_default()
            .pings
            .insert(tx, (addr, Instant::now()));
        let node_key = Some(self.key.public());
        self.send_disco(peer, Via::Udp(addr), &Message::Ping { tx, node_key });
    }

    /// Pings every candidate of `peer` and asks it, via DERP, to ping ours, so
    /// both NATs open at once. At most every 5 s unless `force`.
    fn discover(&mut self, key: &Public, force: bool) {
        if self.udp.is_none() {
            return;
        }
        let Some(peer) = self.peer(key) else { return };
        let now = Instant::now();
        let state = self.states.entry(*key).or_default();
        if !force && state.last_discovery.is_some_and(|t| now - t < DISCOVERY) {
            return;
        }
        state.last_discovery = Some(now);
        let allow_loopback = self.allow_loopback;
        // Filter unsupported IPv6 and unsafe targets BEFORE truncating so
        // IPv6-heavy peers never starve IPv4 or learned candidates.
        let mut candidates: Vec<SocketAddr> = peer
            .endpoints
            .iter()
            .copied()
            .filter(|addr| !addr.is_ipv6() && is_valid_ping_target(addr.ip(), allow_loopback))
            .collect();
        for addr in &state.learned {
            if !addr.is_ipv6()
                && is_valid_ping_target(addr.ip(), allow_loopback)
                && !candidates.contains(addr)
            {
                candidates.push(*addr);
            }
        }
        candidates.truncate(MAX_ENDPOINTS);
        tracing::debug!(peer = ?key, candidates = ?candidates, "disco discovery");
        for addr in candidates {
            self.ping(&peer, addr);
        }
        let ours: Vec<SocketAddr> = self.endpoints.borrow().iter().map(|(a, _)| *a).collect();
        if !ours.is_empty() {
            self.send_disco(&peer, Via::Derp(*key), &Message::CallMeMaybe(ours));
        }
    }

    fn handle_disco(&mut self, via: Via, packet: &[u8]) {
        let Some((sender, message)) = disco::open(&self.disco, packet) else {
            return;
        };
        let peer = self
            .routes
            .borrow()
            .peers
            .values()
            .find(|p| p.disco == sender)
            .cloned();
        let Some(peer) = peer else {
            tracing::debug!("disco message from a node not in the network map");
            return;
        };
        let now = Instant::now();
        tracing::debug!(
            peer = ?peer.key,
            via = %match via { Via::Udp(addr) => addr.to_string(), Via::Derp(_) => "DERP".into() },
            message = ?message,
            "disco received"
        );
        match message {
            Message::Ping { tx, .. } => {
                let src = match via {
                    Via::Udp(addr) => addr,
                    Via::Derp(_) => {
                        SocketAddr::new(DERP_MAGIC_IP.into(), self.routes.borrow().home as u16)
                    }
                };
                if self.states.entry(peer.key).or_default().allow_pong(now) {
                    self.send_disco(&peer, via, &Message::Pong { tx, src });
                }
                if let Via::Udp(addr) = via {
                    self.by_addr.insert(addr, peer.key);
                    let state = self.states.entry(peer.key).or_default();
                    if !state.learned.contains(&addr) {
                        state.learned.push(addr);
                    }
                    // They reached us: confirm the path in our direction too.
                    if state.trusted(now).is_none() {
                        self.ping(&peer, addr);
                    }
                }
            }
            Message::Pong { tx, src } => {
                let Some(state) = self.states.get_mut(&peer.key) else {
                    return;
                };
                let Some((addr, sent)) = state.pings.remove(&tx) else {
                    return;
                };
                if let Via::Udp(from) = via
                    && from != addr
                {
                    return;
                }
                let rtt = now - sent;
                let better = state.best.as_ref().is_none_or(|best| {
                    best.addr == addr
                        || best.trusted_until <= now
                        || rtt + Duration::from_millis(5) < best.rtt
                });
                if better {
                    if state.best.as_ref().is_none_or(|best| best.addr != addr) {
                        tracing::info!(peer = ?peer.key, %addr, rtt_ms = rtt.as_millis() as u64, observed = %src, "Tailscale direct path found");
                    }
                    state.best = Some(Path {
                        addr,
                        rtt,
                        trusted_until: now + TRUST,
                    });
                    self.by_addr.insert(addr, peer.key);
                }
            }
            Message::CallMeMaybe(endpoints) => {
                let allow_loopback = self.allow_loopback;
                let valid: Vec<SocketAddr> = endpoints
                    .into_iter()
                    .filter(|addr| {
                        !addr.is_ipv6() && is_valid_ping_target(addr.ip(), allow_loopback)
                    })
                    .collect();
                let state = self.states.entry(peer.key).or_default();
                for addr in &valid {
                    if !state.learned.contains(addr) {
                        state.learned.push(*addr);
                    }
                }
                state.learned.truncate(MAX_ENDPOINTS * 2);
                for addr in valid.into_iter().take(MAX_ENDPOINTS) {
                    self.ping(&peer, addr);
                }
            }
        }
    }

    /// Whether `region` failed recently and must not be retried yet.
    fn derp_waiting(&self, region: u32) -> bool {
        self.derp_retry
            .get(&region)
            .is_some_and(|(at, _)| Instant::now() < *at)
    }

    fn derp_result(&mut self, region: u32, connected: bool, next_index: usize) {
        self.derp_node_index.insert(region, next_index);
        let is_home = self.routes.borrow().home == region && region != 0;
        if connected {
            self.derp_retry.remove(&region);
            if is_home {
                self.home_failures = 0;
            }
            return;
        }
        if is_home {
            self.home_failures = self.home_failures.saturating_add(1);
            if self.home_failures >= HOME_FAILURES_REMEASURE {
                self.home_failures = 0;
                self.home_unhealthy.send_modify(|n| *n = n.wrapping_add(1));
            }
        }
        let wait = self
            .derp_retry
            .get(&region)
            .map_or(DERP_RETRY, |(_, wait)| (*wait * 2).min(DERP_RETRY_MAX));
        self.derp_retry
            .insert(region, (Instant::now() + wait, wait));
        tracing::debug!(
            region,
            wait_s = wait.as_secs(),
            "Tailscale DERP retry delayed"
        );
    }

    fn connect(&self, region: u32) {
        let routes = self.routes.borrow().clone();
        let nodes: Vec<_> = routes
            .derp
            .regions
            .values()
            .find(|r| r.region_id == region)
            .map(|r| r.nodes.iter().filter(|n| !n.stun_only).cloned().collect())
            .unwrap_or_default();
        if nodes.is_empty() {
            tracing::warn!(region, "Tailscale DERP region missing from the map");
            let links = self.links.clone();
            tokio::spawn(async move {
                let _ = links.send((region, None, 0)).await;
            });
            return;
        }
        let start = self.derp_node_index.get(&region).copied().unwrap_or(0) % nodes.len();
        let (dialer, key, inbound, links) = (
            self.dialer.clone(),
            self.key.clone(),
            self.derp_in.clone(),
            self.links.clone(),
        );
        let home = region == routes.home;
        tokio::spawn(async move {
            let count = nodes.len();
            let mut connected = None;
            let mut next_index = (start + 1) % count;
            for offset in 0..count {
                let idx = (start + offset) % count;
                let node = &nodes[idx];
                match derp::connect(&*dialer, node, &key, home, inbound.clone()).await {
                    Ok(link) => {
                        tracing::info!(region, server = %node.host_name, home, "Tailscale DERP connected");
                        connected = Some(link);
                        // Advance past this node so a later RESTARTING/disconnect
                        // rotates to the next node in the region.
                        next_index = (idx + 1) % count;
                        break;
                    }
                    Err(error) => {
                        tracing::warn!(region, server = %node.host_name, error = %format!("{error:#}"), "Tailscale DERP connection failed");
                    }
                }
            }
            let _ = links.send((region, connected, next_index)).await;
        });
    }

    /// Feeds a WireGuard datagram from `peer` into its tunnel.
    fn wireguard(&mut self, peer: Public, datagram: &[u8]) {
        if !self.routes.borrow().peers.contains_key(&peer) {
            tracing::debug!(peer = ?peer, "WireGuard packet from a node not in the network map");
            return;
        }
        let mut network = Vec::new();
        let mut stack = Vec::new();
        let mut buf = std::mem::take(&mut self.buf);
        {
            let tunnel = self.tunnel(&peer);
            let mut input = datagram;
            loop {
                match tunnel.decapsulate(None, input, &mut buf) {
                    TunnResult::WriteToNetwork(data) => {
                        network.push(data.to_vec());
                        // Queued packets are released one call at a time.
                        input = &[];
                        continue;
                    }
                    TunnResult::WriteToTunnelV4(data, src) => {
                        stack.push((IpAddr::V4(src), data.to_vec()));
                    }
                    TunnResult::WriteToTunnelV6(data, src) => {
                        stack.push((IpAddr::V6(src), data.to_vec()));
                    }
                    TunnResult::Err(error) => {
                        tracing::debug!(peer = ?peer, ?error, "WireGuard rejected a packet");
                    }
                    TunnResult::Done => {}
                }
                break;
            }
        }
        self.buf = buf;
        for datagram in network {
            self.send(&peer, datagram);
        }
        let verified: Vec<Vec<u8>> = {
            let routes = self.routes.borrow();
            stack
                .into_iter()
                .filter_map(|(src, packet)| {
                    // WireGuard cryptokey routing: verify inner source IP maps
                    // back to this peer's AllowedIPs and is not our own IP.
                    if !routes.local_ips.contains(&src)
                        && routes.lookup(src).is_some_and(|p| p.key == peer)
                    {
                        Some(packet)
                    } else {
                        tracing::warn!(
                            peer = ?peer,
                            %src,
                            "WireGuard packet dropped: source IP not in peer AllowedIPs"
                        );
                        None
                    }
                })
                .collect()
        };
        for packet in verified {
            if self.to_stack.try_send(packet).is_err() {
                tracing::debug!("Tailscale netstack is congested; dropping a packet");
            }
        }
    }

    fn on_derp(&mut self, peer: Public, packet: &[u8]) {
        if disco::is_disco(packet) {
            self.handle_disco(Via::Derp(peer), packet);
        } else {
            self.wireguard(peer, packet);
        }
    }

    fn on_udp(&mut self, src: SocketAddr, packet: &[u8]) {
        if stun::is_stun(packet) {
            self.stun_response(packet);
        } else if disco::is_disco(packet) {
            self.handle_disco(Via::Udp(src), packet);
        } else if let Some(peer) = self.by_addr.get(&src).copied() {
            self.wireguard(peer, packet);
        } else {
            tracing::debug!(%src, "UDP packet from an unknown address");
        }
    }

    /// Encrypts a packet from the netstack for the peer routing its destination.
    fn outbound(&mut self, packet: Vec<u8>) {
        let Some(dst) = Tunn::dst_address(&packet) else {
            return;
        };
        let Some(peer) = self.routes.borrow().lookup(dst).map(|p| p.key) else {
            tracing::debug!(%dst, "no Tailscale peer routes this destination");
            return;
        };
        let mut buf = std::mem::take(&mut self.buf);
        let datagram = match self.tunnel(&peer).encapsulate(&packet, &mut buf) {
            TunnResult::WriteToNetwork(data) => Some(data.to_vec()),
            TunnResult::Err(error) => {
                tracing::debug!(peer = ?peer, ?error, "WireGuard could not encrypt");
                None
            }
            _ => None,
        };
        self.buf = buf;
        if let Some(datagram) = datagram {
            self.send(&peer, datagram);
        }
    }

    /// Peers with an open connection, or sent to within [`LINGER`]. Only
    /// their paths are kept alive.
    fn in_use(&self, now: Instant) -> Vec<Public> {
        let routes = self.routes.borrow();
        let mut keys: Vec<Public> = self
            .open
            .borrow()
            .iter()
            .filter_map(|ip| routes.lookup(*ip).map(|p| p.key))
            .collect();
        for (key, state) in &self.states {
            if state.last_send.is_some_and(|t| now - t < LINGER) && !keys.contains(key) {
                keys.push(*key);
            }
        }
        keys
    }

    /// A connection starts after an idle period: refresh our endpoints if
    /// the idle STUN rounds left them stale.
    fn resume(&mut self) {
        if self.last_stun.is_none_or(|t| t.elapsed() >= STUN_INTERVAL) {
            self.stun();
        }
    }

    /// Runs WireGuard timers and heartbeats; whether any peer is in use.
    fn timers(&mut self) -> bool {
        let now = Instant::now();
        let mut buf = std::mem::take(&mut self.buf);
        let mut out = Vec::new();
        let known: Vec<Public> = self.routes.borrow().peers.keys().copied().collect();
        self.tunnels.retain(|key, _| known.contains(key));
        self.states.retain(|key, _| known.contains(key));
        self.by_addr.retain(|_, key| known.contains(key));
        let in_use = self.in_use(now);
        for (peer, tunnel) in &mut self.tunnels {
            if let TunnResult::WriteToNetwork(data) = tunnel.update_timers(&mut buf) {
                out.push((*peer, data.to_vec()));
            }
        }
        self.buf = buf;
        for (peer, datagram) in out {
            self.send(&peer, datagram);
        }
        // Keep paths of peers in use alive; rediscover lost ones.
        let mut heartbeat = Vec::new();
        let mut rediscover = Vec::new();
        for (key, state) in &mut self.states {
            state
                .pings
                .retain(|_, (_, sent)| now - *sent < PING_TIMEOUT);
            if !in_use.contains(key) {
                continue;
            }
            match state.best.as_ref().map(|p| p.addr) {
                Some(addr) if state.last_heartbeat.is_none_or(|t| now - t >= HEARTBEAT) => {
                    state.last_heartbeat = Some(now);
                    heartbeat.push((*key, addr));
                    if state.trusted(now).is_none() {
                        rediscover.push(*key);
                    }
                }
                None => rediscover.push(*key),
                _ => {}
            }
        }
        for (key, addr) in heartbeat {
            if let Some(peer) = self.peer(&key) {
                self.ping(&peer, addr);
            }
        }
        for key in rediscover {
            self.discover(&key, false);
        }
        self.ticks = self.ticks.wrapping_add(1);
        let busy = !in_use.is_empty();
        if self.ticks.is_multiple_of(4) || !busy {
            let snapshot = self
                .states
                .iter()
                .map(|(key, state)| {
                    let trusted = state.trusted(now);
                    let status = PathStatus {
                        direct: trusted,
                        rtt_ms: trusted
                            .and(state.best.as_ref())
                            .map(|p| p.rtt.as_millis() as u64),
                        active: in_use.contains(key),
                    };
                    (*key, status)
                })
                .collect();
            *self.paths.lock().unwrap() = snapshot;
        }
        busy
    }

    /// Forgets what belonged to the previous network: DERP links (they
    /// reconnect on demand, the home region at once), direct paths and our
    /// candidates. WireGuard sessions survive; only their transport changes.
    fn network_changed(&mut self) {
        self.regions.clear();
        self.derp_retry.clear();
        self.derp_node_index.clear();
        self.home_failures = 0;
        self.by_addr.clear();
        for state in self.states.values_mut() {
            state.best = None;
            state.pings.clear();
            state.learned.clear();
            state.last_discovery = None;
        }
        self.stun_addrs.clear();
        self.stun_round.clear();
        self.stun_pending.clear();
        self.publish();
        self.stun();
        let home = self.routes.borrow().home;
        if home != 0 {
            self.regions
                .insert(home, Region::Connecting(VecDeque::new()));
            self.connect(home);
        }
        tracing::info!("Tailscale network changed; reconnecting relays and rediscovering paths");
    }

    /// Asks a few DERP nodes' STUN servers for our public UDP address.
    fn stun(&mut self) {
        if self.udp.is_none() {
            return;
        }
        // Close the previous round: publish its addresses if they changed.
        let mut round = std::mem::take(&mut self.stun_round);
        round.sort();
        let mut published = self.stun_addrs.clone();
        published.sort();
        if !round.is_empty() && round != published {
            self.stun_addrs = round;
            self.publish();
        }
        let Some(udp) = &self.udp else { return };
        let now = Instant::now();
        self.last_stun = Some(now);
        self.stun_pending
            .retain(|_, sent| now - *sent < PING_TIMEOUT);
        let routes = self.routes.borrow();
        let mut servers: Vec<SocketAddr> = Vec::new();
        let preferred = routes
            .derp
            .regions
            .values()
            .filter(|r| r.region_id == routes.home);
        for region in preferred.chain(routes.derp.regions.values()) {
            for node in &region.nodes {
                if node.stun_port < 0 {
                    continue;
                }
                let port = if node.stun_port == 0 {
                    3478
                } else {
                    node.stun_port as u16
                };
                if let Ok(ip) = node.ipv4.parse::<Ipv4Addr>() {
                    let addr = SocketAddr::new(ip.into(), port);
                    if !servers.contains(&addr) {
                        servers.push(addr);
                    }
                }
            }
            if servers.len() >= 3 {
                break;
            }
        }
        drop(routes);
        for server in servers.into_iter().take(3) {
            let tx: [u8; 12] = rand::random();
            if udp.try_send_to(&stun::request(&tx), server).is_ok() {
                self.stun_pending.insert(tx, now);
            }
        }
    }

    fn stun_response(&mut self, packet: &[u8]) {
        let Some((tx, mapped)) = stun::response(packet) else {
            return;
        };
        if self.stun_pending.remove(&tx).is_none() || !mapped.is_ipv4() {
            return;
        }
        if !self.stun_round.contains(&mapped) {
            self.stun_round.push(mapped);
        }
        // The first answer is published at once; later rounds when they end.
        if self.stun_addrs.is_empty() {
            self.stun_addrs = self.stun_round.clone();
            self.publish();
        }
    }

    /// Reports our candidates: the STUN-mapped address when known, and the
    /// LAN address even without it (peers on the same network, or STUN
    /// blocked upstream).
    fn publish(&mut self) {
        let port = self
            .udp
            .as_ref()
            .and_then(|u| u.local_addr().ok())
            .map(|a| a.port());
        let mut endpoints: Endpoints = Vec::new();
        for mapped in &self.stun_addrs {
            endpoints.push((*mapped, ENDPOINT_STUN));
        }
        if let (Some(ip), Some(port)) = (self.local_ip, port) {
            let local = SocketAddr::new(ip, port);
            if !self.stun_addrs.contains(&local) {
                endpoints.push((local, ENDPOINT_LOCAL));
            }
        }
        if *self.endpoints.borrow() == endpoints {
            return;
        }
        tracing::info!(endpoints = ?endpoints.iter().map(|e| e.0).collect::<Vec<_>>(), "Tailscale UDP endpoints");
        self.endpoints.send_replace(endpoints);
    }
}

/// A UDP socket on the current egress and its receive task, which forwards
/// datagrams to `udp_in` until the returned token (or `stop`) is cancelled.
async fn open_udp(
    dialer: &dyn Dialer,
    udp_in: mpsc::Sender<(SocketAddr, Vec<u8>)>,
    stop: &CancellationToken,
) -> (Option<Arc<UdpSocket>>, CancellationToken) {
    let token = stop.child_token();
    let socket = match dialer.bind_udp().await {
        Ok(socket) => Arc::new(socket),
        Err(error) => {
            tracing::warn!(error = %format!("{error:#}"), "Tailscale UDP unavailable; peers are reached through DERP only");
            return (None, token);
        }
    };
    let (receiver, done) = (socket.clone(), token.clone());
    tokio::spawn(async move {
        let mut buf = vec![0u8; BUFFER];
        loop {
            tokio::select! {
                _ = done.cancelled() => break,
                received = receiver.recv_from(&mut buf) => match received {
                    Ok((n, src)) => {
                        if udp_in.try_send((src, buf[..n].to_vec())).is_err() && udp_in.is_closed() {
                            break;
                        }
                    }
                    Err(error) => {
                        tracing::debug!(%error, "Tailscale UDP receive failed");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                },
            }
        }
    });
    (Some(socket), token)
}

/// Runs until `stop`. `from_stack` carries packets to encrypt; decrypted
/// packets go to `to_stack`; discovered UDP candidates go to `endpoints`.
#[allow(clippy::too_many_arguments)]
pub async fn run(
    key: Private,
    disco: Private,
    dialer: Arc<dyn Dialer>,
    routes: watch::Receiver<Routes>,
    open: watch::Receiver<Vec<IpAddr>>,
    from_stack: mpsc::Receiver<Vec<u8>>,
    to_stack: mpsc::Sender<Vec<u8>>,
    endpoints: watch::Sender<Endpoints>,
    paths: Paths,
    network: watch::Receiver<u64>,
    home_unhealthy: watch::Sender<u64>,
    direct_udp: bool,
    stop: CancellationToken,
) {
    run_inner(
        key,
        disco,
        dialer,
        routes,
        open,
        from_stack,
        to_stack,
        endpoints,
        paths,
        network,
        home_unhealthy,
        direct_udp,
        stop,
        false,
    )
    .await;
}

#[allow(clippy::too_many_arguments)]
async fn run_inner(
    key: Private,
    disco: Private,
    dialer: Arc<dyn Dialer>,
    routes: watch::Receiver<Routes>,
    open: watch::Receiver<Vec<IpAddr>>,
    mut from_stack: mpsc::Receiver<Vec<u8>>,
    to_stack: mpsc::Sender<Vec<u8>>,
    endpoints: watch::Sender<Endpoints>,
    paths: Paths,
    mut network: watch::Receiver<u64>,
    home_unhealthy: watch::Sender<u64>,
    direct_udp: bool,
    stop: CancellationToken,
    allow_loopback: bool,
) {
    let (derp_in, mut derp_rx) = mpsc::channel(1024);
    let (links, mut links_rx) = mpsc::channel(16);
    let (udp_in, mut udp_rx) = mpsc::channel::<(SocketAddr, Vec<u8>)>(1024);
    let (udp, udp_stop, local_ip) = if direct_udp {
        let (udp, udp_stop) = open_udp(&*dialer, udp_in.clone(), &stop).await;
        let local_ip = dialer.local_ipv4().await;
        (udp, udp_stop, local_ip)
    } else {
        tracing::info!("Tailscale direct UDP disabled; peers are reached through DERP only");
        (None, stop.child_token(), None)
    };
    let mut router = Router {
        key,
        disco,
        dialer,
        routes: routes.clone(),
        open,
        regions: HashMap::new(),
        derp_retry: HashMap::new(),
        derp_node_index: HashMap::new(),
        home_failures: 0,
        home_unhealthy,
        tunnels: HashMap::new(),
        states: HashMap::new(),
        by_addr: HashMap::new(),
        next_index: rand::random::<u32>() & 0x00ff_ffff,
        to_stack,
        derp_in,
        links,
        udp,
        udp_stop,
        local_ip,
        stun_pending: HashMap::new(),
        last_stun: None,
        stun_addrs: Vec::new(),
        stun_round: Vec::new(),
        endpoints,
        paths,
        ticks: 0,
        buf: vec![0; BUFFER],
        allow_loopback,
    };
    router.publish();
    let mut routes = routes;
    // WireGuard timers run every 250 ms only while a peer is in use.
    let mut busy = true;
    let mut tick = Instant::now();
    let mut home_check = tokio::time::interval(Duration::from_secs(5));
    let mut stun_timer = tokio::time::interval(STUN_INTERVAL);
    let mut watching_network = true;
    loop {
        tokio::select! {
            biased;
            _ = stop.cancelled() => break,
            Some((region, link, next_index)) = links_rx.recv() => {
                router.derp_result(region, link.is_some(), next_index);
                match (router.regions.remove(&region), link) {
                    (Some(Region::Connecting(queue)), Some(link)) => {
                        for (peer, packet) in queue {
                            link.send(peer, packet);
                        }
                        router.regions.insert(region, Region::Up(link));
                    }
                    (_, Some(link)) => { router.regions.insert(region, Region::Up(link)); }
                    (_, None) => {}
                }
            }
            Some((src, packet)) = udp_rx.recv() => router.on_udp(src, &packet),
            Some((peer, packet)) = derp_rx.recv() => router.on_derp(peer, &packet),
            packet = from_stack.recv() => match packet {
                Some(packet) => {
                    if !busy {
                        busy = true;
                        tick = tick.min(Instant::now() + TICK);
                        router.resume();
                    }
                    router.outbound(packet);
                }
                None => break,
            },
            changed = routes.changed() => {
                if changed.is_err() { break }
                if router.stun_addrs.is_empty() { router.stun(); }
            }
            // The device moved to another network: old sockets, relays and
            // paths are bound to the previous one.
            changed = network.changed(), if watching_network => {
                if changed.is_err() {
                    watching_network = false;
                    continue;
                }
                router.udp_stop.cancel();
                if direct_udp {
                    let (udp, udp_stop) = open_udp(&*router.dialer, udp_in.clone(), &stop).await;
                    router.udp = udp;
                    router.udp_stop = udp_stop;
                    router.local_ip = router.dialer.local_ipv4().await;
                } else {
                    router.udp = None;
                    router.udp_stop = stop.child_token();
                    router.local_ip = None;
                }
                router.network_changed();
            }
            _ = tokio::time::sleep_until(tick) => {
                busy = router.timers();
                tick = Instant::now() + if busy { TICK } else { IDLE_TICK };
            }
            _ = stun_timer.tick() => {
                if busy || router.last_stun.is_none_or(|t| t.elapsed() >= STUN_IDLE) {
                    router.stun();
                }
            }
            // Peers reach us only through the home region: keep it connected.
            _ = home_check.tick() => {
                let home = router.routes.borrow().home;
                let up = matches!(router.regions.get(&home), Some(Region::Up(link)) if !link.is_closed())
                    || matches!(router.regions.get(&home), Some(Region::Connecting(_)));
                if home != 0 && !up && !router.derp_waiting(home) {
                    router.regions.insert(home, Region::Connecting(VecDeque::new()));
                    router.connect(home);
                }
                router.regions.retain(|_, region| !matches!(region, Region::Up(link) if link.is_closed()));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clyntis_protocol::BoxStream;

    struct Loopback;
    #[async_trait::async_trait]
    impl Dialer for Loopback {
        async fn connect_tcp(&self, _: &str, _: u16) -> anyhow::Result<BoxStream> {
            anyhow::bail!("no DERP in this test")
        }
        async fn connect_tls(&self, _: &str, _: u16) -> anyhow::Result<BoxStream> {
            anyhow::bail!("no DERP in this test")
        }
        async fn resolve(&self, _: &str) -> anyhow::Result<Vec<IpAddr>> {
            Ok(vec![])
        }
        async fn bind_udp(&self) -> anyhow::Result<UdpSocket> {
            Ok(UdpSocket::bind("127.0.0.1:0").await?)
        }
        async fn local_ipv4(&self) -> Option<IpAddr> {
            None
        }
    }

    /// An IPv4/UDP packet from 100.64.0.1 to 100.64.0.2 with `payload`.
    fn ip_packet(payload: &[u8]) -> Vec<u8> {
        let total = 20 + 8 + payload.len();
        let mut p = vec![
            0x45,
            0,
            (total >> 8) as u8,
            total as u8,
            0,
            0,
            0,
            0,
            64,
            17,
            0,
            0,
        ];
        p.extend_from_slice(&[100, 64, 0, 1, 100, 64, 0, 2]);
        let mut sum: u32 = p
            .chunks(2)
            .map(|c| u16::from_be_bytes([c[0], c[1]]) as u32)
            .sum();
        while sum > 0xffff {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        let checksum = !(sum as u16);
        p[10..12].copy_from_slice(&checksum.to_be_bytes());
        p.extend_from_slice(&[0x30, 0x39, 0x30, 0x39]);
        p.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        p.extend_from_slice(&[0, 0]);
        p.extend_from_slice(payload);
        p
    }

    #[tokio::test]
    async fn finds_a_direct_path_and_carries_wireguard_over_it() {
        let (ours, our_disco) = (Private::generate(), Private::generate());
        let (theirs, their_disco) = (Private::generate(), Private::generate());
        let peer_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer = Peer {
            key: theirs.public(),
            region: 0,
            disco: their_disco.public(),
            endpoints: vec![peer_socket.local_addr().unwrap()],
        };
        let routes = Routes {
            table: vec![("100.64.0.2/32".parse().unwrap(), peer.clone())],
            peers: HashMap::from([(peer.key, peer)]),
            ..Default::default()
        };
        let (_routes_tx, routes_rx) = watch::channel(routes);
        let (to_router, from_stack) = mpsc::channel(16);
        let (to_stack, _from_router) = mpsc::channel(16);
        let (endpoints, _) = watch::channel(Vec::new());
        let stop = CancellationToken::new();
        tokio::spawn(run_inner(
            ours.clone(),
            our_disco.clone(),
            Arc::new(Loopback),
            routes_rx,
            watch::channel(Vec::new()).1,
            from_stack,
            to_stack,
            endpoints,
            Default::default(),
            watch::channel(0).1,
            watch::channel(0).0,
            true,
            stop.clone(),
            true,
        ));
        let packet = ip_packet(b"direct");
        to_router.send(packet.clone()).await.unwrap();
        let mut their_tunnel = Tunn::new(
            theirs.0.clone(),
            x25519_dalek::PublicKey::from(ours.public().0),
            None,
            None,
            7,
            None,
        );
        let mut buf = vec![0u8; BUFFER];
        let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
        let mut ponged = false;
        loop {
            let (n, from) = tokio::time::timeout_at(deadline, peer_socket.recv_from(&mut buf))
                .await
                .expect("no direct traffic")
                .unwrap();
            let data = buf[..n].to_vec();
            if let Some((sender, message)) = disco::open(&their_disco, &data) {
                assert_eq!(sender, our_disco.public());
                if let Message::Ping { tx, node_key } = message {
                    assert_eq!(node_key, Some(ours.public()));
                    let pong = disco::seal(
                        &their_disco,
                        &our_disco.public(),
                        &Message::Pong { tx, src: from },
                    );
                    peer_socket.send_to(&pong, from).await.unwrap();
                    ponged = true;
                }
                continue;
            }
            // WireGuard over the direct path only after our pong.
            assert!(
                ponged,
                "WireGuard sent directly before the path was confirmed"
            );
            let mut out = vec![0u8; BUFFER];
            let mut input = data.as_slice();
            loop {
                match their_tunnel.decapsulate(None, input, &mut out) {
                    TunnResult::WriteToNetwork(reply) => {
                        peer_socket.send_to(reply, from).await.unwrap();
                        input = &[];
                    }
                    TunnResult::WriteToTunnelV4(inner, _) => {
                        assert_eq!(inner, &packet[..]);
                        stop.cancel();
                        return;
                    }
                    _ => break,
                }
            }
        }
    }

    #[test]
    fn filters_unsafe_ping_targets() {
        assert!(!is_valid_ping_target(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            false
        ));
        assert!(!is_valid_ping_target(
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            false
        ));
        assert!(!is_valid_ping_target(
            IpAddr::V4(Ipv4Addr::BROADCAST),
            false
        ));
        assert!(!is_valid_ping_target(
            IpAddr::V4(Ipv4Addr::new(224, 0, 0, 1)),
            false
        ));
        assert!(!is_valid_ping_target(
            IpAddr::V4(Ipv4Addr::new(169, 254, 10, 20)),
            false
        ));
        assert!(!is_valid_ping_target(
            IpAddr::V6(std::net::Ipv6Addr::LOCALHOST),
            false
        ));
        assert!(is_valid_ping_target(
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
            false
        ));
    }

    #[test]
    fn rate_limits_pongs_per_peer() {
        let mut state = PeerState::default();
        let start = Instant::now();
        for _ in 0..MAX_PONGS_PER_WINDOW {
            assert!(state.allow_pong(start));
        }
        assert!(!state.allow_pong(start));
        assert!(state.allow_pong(start + PONG_RATE_WINDOW));
    }

    fn ip_packet_from(src: [u8; 4], dst: [u8; 4], payload: &[u8]) -> Vec<u8> {
        let total = 20 + 8 + payload.len();
        let mut p = vec![
            0x45,
            0,
            (total >> 8) as u8,
            total as u8,
            0,
            0,
            0,
            0,
            64,
            17,
            0,
            0,
        ];
        p.extend_from_slice(&src);
        p.extend_from_slice(&dst);
        let mut sum: u32 = p
            .chunks(2)
            .map(|c| u16::from_be_bytes([c[0], c[1]]) as u32)
            .sum();
        while sum > 0xffff {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        let checksum = !(sum as u16);
        p[10..12].copy_from_slice(&checksum.to_be_bytes());
        p.extend_from_slice(&[0x30, 0x39, 0x30, 0x39]);
        p.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        p.extend_from_slice(&[0, 0]);
        p.extend_from_slice(payload);
        p
    }

    fn make_test_router(
        ours: Private,
        our_disco: Private,
        dialer: Arc<dyn Dialer>,
        routes: Routes,
        udp: Option<Arc<UdpSocket>>,
        allow_loopback: bool,
    ) -> (Router, mpsc::Receiver<Vec<u8>>, mpsc::Receiver<LinkEvent>) {
        let (_routes_tx, routes_rx) = watch::channel(routes);
        // Leak `_routes_tx`? No — keep a sender in a background future or return it;
        // `watch::Receiver::borrow()` works even after sender drops.
        let (to_stack, from_router) = mpsc::channel(16);
        let (derp_in, _derp_rx) = mpsc::channel(16);
        let (links, links_rx) = mpsc::channel(16);
        let (endpoints, _) = watch::channel(Vec::new());
        let (home_unhealthy, _) = watch::channel(0);
        let router = Router {
            key: ours,
            disco: our_disco,
            dialer,
            routes: routes_rx,
            open: watch::channel(Vec::new()).1,
            regions: HashMap::new(),
            derp_retry: HashMap::new(),
            derp_node_index: HashMap::new(),
            home_failures: 0,
            home_unhealthy,
            tunnels: HashMap::new(),
            states: HashMap::new(),
            by_addr: HashMap::new(),
            next_index: 1,
            to_stack,
            derp_in,
            links,
            udp,
            udp_stop: CancellationToken::new(),
            local_ip: None,
            stun_pending: HashMap::new(),
            last_stun: None,
            stun_addrs: Vec::new(),
            stun_round: Vec::new(),
            endpoints,
            paths: Default::default(),
            ticks: 0,
            buf: vec![0; BUFFER],
            allow_loopback,
        };
        (router, from_router, links_rx)
    }

    #[tokio::test]
    async fn drops_wireguard_packets_with_spoofed_source_ip() {
        let (ours, our_disco) = (Private::generate(), Private::generate());
        let (peer_a, disco_a) = (Private::generate(), Private::generate());
        let (peer_b, disco_b) = (Private::generate(), Private::generate());
        let a = Peer {
            key: peer_a.public(),
            region: 0,
            disco: disco_a.public(),
            endpoints: vec![],
        };
        let b = Peer {
            key: peer_b.public(),
            region: 0,
            disco: disco_b.public(),
            endpoints: vec![],
        };
        // peer_a owns 100.64.0.2/32; peer_b is an exit node with 100.64.0.3/32 and 0.0.0.0/0.
        let routes = Routes {
            table: vec![
                ("100.64.0.2/32".parse().unwrap(), a.clone()),
                ("100.64.0.3/32".parse().unwrap(), b.clone()),
                ("0.0.0.0/0".parse().unwrap(), b.clone()),
            ],
            peers: HashMap::from([(a.key, a.clone()), (b.key, b.clone())]),
            local_ips: vec!["100.64.0.1".parse().unwrap()],
            ..Default::default()
        };
        let (mut router, mut from_router, _links_rx) = make_test_router(
            ours.clone(),
            our_disco,
            Arc::new(Loopback),
            routes,
            None,
            false,
        );

        // Complete a WireGuard handshake between peer_b and our router.
        let mut b_tunn = Tunn::new(
            peer_b.0.clone(),
            x25519_dalek::PublicKey::from(ours.public().0),
            None,
            None,
            11,
            None,
        );
        let mut buf = vec![0u8; BUFFER];
        let TunnResult::WriteToNetwork(init) = b_tunn.format_handshake_initiation(&mut buf, false)
        else {
            panic!("expected handshake init");
        };
        let init = init.to_vec();
        // Feed init directly to our router's tunnel to get the handshake response.
        let mut resp_buf = vec![0u8; BUFFER];
        let TunnResult::WriteToNetwork(resp) =
            router
                .tunnel(&b.key)
                .decapsulate(None, &init, &mut resp_buf)
        else {
            panic!("expected handshake response");
        };
        let resp = resp.to_vec();
        let TunnResult::WriteToNetwork(confirm) = b_tunn.decapsulate(None, &resp, &mut buf) else {
            panic!("expected handshake confirmation keepalive");
        };
        router.wireguard(b.key, confirm);

        // 1. peer_b spoofs peer_a's IP (100.64.0.2): MUST be dropped even though
        //    peer_b has 0.0.0.0/0 (longest-prefix match belongs to peer_a).
        let spoofed_peer = ip_packet_from([100, 64, 0, 2], [100, 64, 0, 1], b"spoof-a");
        let TunnResult::WriteToNetwork(dg) = b_tunn.encapsulate(&spoofed_peer, &mut buf) else {
            panic!("expected encrypted datagram");
        };
        router.wireguard(b.key, dg);
        assert!(from_router.try_recv().is_err());

        // 2. peer_b spoofs our own local IP (100.64.0.1): MUST be dropped.
        let spoofed_local = ip_packet_from([100, 64, 0, 1], [100, 64, 0, 1], b"spoof-me");
        let TunnResult::WriteToNetwork(dg) = b_tunn.encapsulate(&spoofed_local, &mut buf) else {
            panic!("expected encrypted datagram");
        };
        router.wireguard(b.key, dg);
        assert!(from_router.try_recv().is_err());

        // 3. peer_b sends from its own IP (100.64.0.3): MUST be delivered.
        let legit_own = ip_packet_from([100, 64, 0, 3], [100, 64, 0, 1], b"legit-b");
        let TunnResult::WriteToNetwork(dg) = b_tunn.encapsulate(&legit_own, &mut buf) else {
            panic!("expected encrypted datagram");
        };
        router.wireguard(b.key, dg);
        assert_eq!(from_router.try_recv().unwrap(), legit_own);

        // 4. peer_b (exit node) sends from public IP 8.8.8.8: MUST be delivered.
        let legit_exit = ip_packet_from([8, 8, 8, 8], [100, 64, 0, 1], b"legit-exit");
        let TunnResult::WriteToNetwork(dg) = b_tunn.encapsulate(&legit_exit, &mut buf) else {
            panic!("expected encrypted datagram");
        };
        router.wireguard(b.key, dg);
        assert_eq!(from_router.try_recv().unwrap(), legit_exit);
    }

    #[tokio::test]
    async fn filters_ipv6_endpoints_before_truncating_candidates() {
        let (ours, our_disco) = (Private::generate(), Private::generate());
        let (theirs, their_disco) = (Private::generate(), Private::generate());
        let peer_v4 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let v4_addr = peer_v4.local_addr().unwrap();
        // 10 IPv6 endpoints followed by 1 valid IPv4 endpoint: previously
        // `truncate(8)` / `take(8)` kept only IPv6 and pinged nothing.
        let mut endpoints: Vec<SocketAddr> = (0..10u16)
            .map(|i| format!("[2001:db8::{i}]:41641").parse().unwrap())
            .collect();
        endpoints.push(v4_addr);

        let peer = Peer {
            key: theirs.public(),
            region: 0,
            disco: their_disco.public(),
            endpoints: endpoints.clone(),
        };
        let routes = Routes {
            table: vec![("100.64.0.2/32".parse().unwrap(), peer.clone())],
            peers: HashMap::from([(peer.key, peer.clone())]),
            ..Default::default()
        };
        let our_udp = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        our_udp.writable().await.unwrap();
        let (mut router, _from_router, _links_rx) = make_test_router(
            ours,
            our_disco.clone(),
            Arc::new(Loopback),
            routes,
            Some(our_udp),
            true,
        );

        // 1. discover() must reach the trailing IPv4 endpoint.
        router.discover(&peer.key, true);
        let mut buf = vec![0u8; 2048];
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), peer_v4.recv_from(&mut buf))
            .await
            .expect("discover() starved IPv4 behind IPv6 endpoints")
            .unwrap();
        assert!(matches!(
            disco::open(&their_disco, &buf[..n]),
            Some((_, Message::Ping { .. }))
        ));

        // 2. CallMeMaybe with 10 IPv6 endpoints before the IPv4 endpoint must also ping IPv4.
        let cmm = disco::seal(
            &their_disco,
            &our_disco.public(),
            &Message::CallMeMaybe(endpoints),
        );
        router.handle_disco(Via::Derp(peer.key), &cmm);
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), peer_v4.recv_from(&mut buf))
            .await
            .expect("CallMeMaybe starved IPv4 behind IPv6 endpoints")
            .unwrap();
        assert!(matches!(
            disco::open(&their_disco, &buf[..n]),
            Some((_, Message::Ping { .. }))
        ));
    }

    #[tokio::test]
    async fn derp_connect_fails_over_to_backup_node_in_region() {
        use crate::tailcfg::{DerpNode, DerpRegion};
        use std::sync::Mutex;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        struct FailoverDialer {
            attempts: Mutex<Vec<String>>,
            server: Mutex<Option<tokio::io::DuplexStream>>,
        }
        #[async_trait::async_trait]
        impl Dialer for FailoverDialer {
            async fn connect_tcp(&self, _: &str, _: u16) -> anyhow::Result<BoxStream> {
                anyhow::bail!("unused")
            }
            async fn connect_tls(&self, host: &str, _: u16) -> anyhow::Result<BoxStream> {
                self.attempts.lock().unwrap().push(host.to_owned());
                if host == "derp1a.test" {
                    anyhow::bail!("node 1a down");
                }
                Ok(Box::new(
                    self.server
                        .lock()
                        .unwrap()
                        .take()
                        .ok_or_else(|| anyhow::anyhow!("no stream"))?,
                ))
            }
            async fn resolve(&self, _: &str) -> anyhow::Result<Vec<IpAddr>> {
                Ok(vec![])
            }
            async fn bind_udp(&self) -> anyhow::Result<UdpSocket> {
                anyhow::bail!("unused")
            }
            async fn local_ipv4(&self) -> Option<IpAddr> {
                None
            }
        }

        let (client_io, mut server_io) = tokio::io::duplex(1 << 16);
        let dialer = Arc::new(FailoverDialer {
            attempts: Mutex::new(Vec::new()),
            server: Mutex::new(Some(client_io)),
        });
        let derp_map = DerpMap {
            regions: std::collections::BTreeMap::from([(
                "1".into(),
                DerpRegion {
                    region_id: 1,
                    region_code: "nyc".into(),
                    avoid: false,
                    no_measure_no_home: false,
                    nodes: vec![
                        DerpNode {
                            name: "1a".into(),
                            host_name: "derp1a.test".into(),
                            ..Default::default()
                        },
                        DerpNode {
                            name: "1b".into(),
                            host_name: "derp1b.test".into(),
                            ..Default::default()
                        },
                    ],
                },
            )]),
        };
        let routes = Routes {
            derp: derp_map,
            home: 1,
            ..Default::default()
        };
        let (router, _from_router, mut links_rx) = make_test_router(
            Private::generate(),
            Private::generate(),
            dialer.clone(),
            routes,
            None,
            false,
        );

        let serve = tokio::spawn(async move {
            let server_key = Private::generate();
            let mut req = Vec::new();
            while !req.ends_with(b"\r\n\r\n") {
                let mut b = [0u8; 1];
                server_io.read_exact(&mut b).await.unwrap();
                req.push(b[0]);
            }
            server_io
                .write_all(
                    b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: DERP\r\nConnection: Upgrade\r\n\r\n",
                )
                .await
                .unwrap();
            let mut greeting = b"DERP\xf0\x9f\x94\x91".to_vec();
            greeting.extend_from_slice(&server_key.public().0);
            let mut f = vec![0x01];
            f.extend_from_slice(&(greeting.len() as u32).to_be_bytes());
            f.extend_from_slice(&greeting);
            server_io.write_all(&f).await.unwrap();
            // Read CLIENT_INFO frame (type 0x02 + 4B len + payload)
            let mut hdr = [0u8; 5];
            server_io.read_exact(&mut hdr).await.unwrap();
            assert_eq!(hdr[0], 0x02);
            let len = u32::from_be_bytes(hdr[1..5].try_into().unwrap()) as usize;
            let mut payload = vec![0u8; len];
            server_io.read_exact(&mut payload).await.unwrap();
            let client = Public(payload[..32].try_into().unwrap());
            let info = derp::seal(&server_key, &client, b"{}");
            let mut f = vec![0x03];
            f.extend_from_slice(&(info.len() as u32).to_be_bytes());
            f.extend_from_slice(&info);
            server_io.write_all(&f).await.unwrap();
            server_io
        });

        router.connect(1);
        let (region, link, next_index) =
            tokio::time::timeout(Duration::from_secs(3), links_rx.recv())
                .await
                .expect("DERP failover timed out")
                .unwrap();
        assert_eq!(region, 1);
        assert!(
            link.is_some(),
            "expected fallback connection to derp1b.test"
        );
        assert_eq!(next_index, 0);
        assert_eq!(
            *dialer.attempts.lock().unwrap(),
            vec!["derp1a.test".to_owned(), "derp1b.test".to_owned()]
        );
        let _server_io = serve.await.unwrap();
    }
}
