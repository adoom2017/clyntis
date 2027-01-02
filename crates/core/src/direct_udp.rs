//! Per-source-port (Full-Cone) direct UDP NAT for TUN flows routed to `DIRECT`.
//!
//! Apps such as Bilibili PCDN/P2P and Xiaohongshu open hundreds of UDP targets
//! from a single local `(src_ip, src_port)`. Multiplexing all `DIRECT` targets
//! of one `(source, ipv6, loopback)` onto a single unbound OS `UdpSocket` keeps
//! FD, task, channel, and `traffic::Tracker` counts O(source ports) instead of
//! O(4-tuples), while preserving Full-Cone NAT semantics, Fake-IP source
//! restoration, routing/adblock/MITM checks, and exact byte accounting.

use super::{
    Budget, Drops, Flow, INGRESS_POOL, Reply, TaskDone, is_non_unicast_udp_target,
    udp_table::{
        IDLE_EVICT_AFTER, PER_SOURCE_EVICT_IDLE, QUIC_IDLE_EVICT_AFTER, UNREPLIED_EVICT_AFTER,
    },
};
use crate::{Core, Routed, UdpRoute, traffic};
use anyhow::{Context, Result};
use async_trait::async_trait;
use clyntis_protocol::{Datagram, Target};
use smoltcp::wire::{IpAddress, IpEndpoint};
use std::{
    collections::{HashMap, VecDeque},
    io,
    net::{IpAddr, Ipv6Addr, SocketAddr},
    sync::{Arc, Mutex as StdMutex, atomic::Ordering},
    time::Duration,
};
use tokio::{
    sync::{Notify, mpsc},
    task::JoinSet,
    time::Instant,
};

/// Uniquely identifies one shared OS `UdpSocket` for a local TUN source port.
///
/// Address family (`ipv6`) and `loopback` are separated because desktop
/// `PlatformHooks::prepare_socket` binds non-loopback sockets to the physical
/// egress interface (where `send_to(127.0.0.1)` fails) while leaving loopback
/// sockets unbound to a physical interface.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub(super) struct DirectSocketKey {
    pub(super) source: IpEndpoint,
    pub(super) ipv6: bool,
    pub(super) loopback: bool,
}

impl DirectSocketKey {
    pub(super) fn for_remote(source: IpEndpoint, remote: SocketAddr) -> Self {
        Self {
            source,
            ipv6: remote.is_ipv6(),
            loopback: remote.ip().is_loopback(),
        }
    }
}

/// Result of routing a brand-new non-DNS unicast TUN UDP flow.
pub(super) enum ResolvedUdp {
    Direct { route: UdpRoute, remote: SocketAddr },
    Proxy { route: UdpRoute },
}

/// Evaluates routing, Fake-IP restoration, QUIC SNI sniffing, adblock, and MITM
/// QUIC policy for a new UDP flow, and resolves the remote `SocketAddr` when
/// the decision is `DIRECT`.
pub(super) async fn resolve_udp(
    core: Arc<Core>,
    flow: Flow,
    sniff: Option<Vec<u8>>,
) -> Result<ResolvedUdp> {
    let resolve = async {
        let target = Target::new(flow.target.addr.to_string(), flow.target.port)?;
        let source = format!("tun:{}", flow.source);
        let route = core
            .route_udp(&target, Some(&source), sniff.as_deref())
            .await?;
        if route.decision.node == "DIRECT" {
            let remote = core
                .resolver
                .lookup(&route.destination.host, route.destination.port)
                .await?
                .into_iter()
                .next()
                .context("no UDP address")?;
            Ok(ResolvedUdp::Direct { route, remote })
        } else {
            Ok(ResolvedUdp::Proxy { route })
        }
    };
    tokio::select! {
        biased;
        _ = core.stop.cancelled() => anyhow::bail!("core stopped"),
        result = tokio::time::timeout(Duration::from_secs(20), resolve) => result?,
    }
}

struct DestEntry {
    tun_target: IpEndpoint,
    remote: SocketAddr,
    last_active: Instant,
    replied: bool,
    is_quic: bool,
}

impl DestEntry {
    fn idle_limit(&self, budget: Budget) -> Duration {
        if self.replied {
            budget.udp_replied_idle(self.tun_target.port)
        } else {
            budget.udp_unreplied_idle
        }
    }
}

#[derive(Default)]
struct PortDestinations {
    by_tun: HashMap<IpEndpoint, DestEntry>,
    by_remote: HashMap<SocketAddr, IpEndpoint>,
    closed: bool,
}

enum InsertOutcome {
    Inserted { is_new: bool, evicted_count: usize },
    RemoteCollision,
    PortClosed,
}

impl PortDestinations {
    fn expire(&mut self, now: Instant, budget: Budget) -> usize {
        let expired: Vec<IpEndpoint> = self
            .by_tun
            .iter()
            .filter(|(_, entry)| {
                now.saturating_duration_since(entry.last_active) >= entry.idle_limit(budget)
            })
            .map(|(tun_target, _)| *tun_target)
            .collect();
        let count = expired.len();
        for tun_target in expired {
            self.remove_target(&tun_target);
        }
        count
    }

    fn purge_stale(&mut self, now: Instant, max_idle: Duration) -> usize {
        let quic_max_idle = QUIC_IDLE_EVICT_AFTER.min(max_idle);
        let stale: Vec<IpEndpoint> = self
            .by_tun
            .iter()
            .filter(|(_, entry)| {
                let idle = now.saturating_duration_since(entry.last_active);
                (!entry.replied && idle >= PER_SOURCE_EVICT_IDLE)
                    || (entry.is_quic && idle >= quic_max_idle)
                    || idle >= max_idle
            })
            .map(|(tun_target, _)| *tun_target)
            .collect();
        let count = stale.len();
        for tun_target in stale {
            self.remove_target(&tun_target);
        }
        count
    }

    fn next_expiry(&self, now: Instant, budget: Budget) -> Option<Duration> {
        self.by_tun
            .values()
            .map(|entry| {
                let elapsed = now.saturating_duration_since(entry.last_active);
                entry.idle_limit(budget).saturating_sub(elapsed)
            })
            .min()
    }

    fn remove_target(&mut self, tun_target: &IpEndpoint) -> Option<DestEntry> {
        let entry = self.by_tun.remove(tun_target)?;
        if self.by_remote.get(&entry.remote) == Some(tun_target) {
            self.by_remote.remove(&entry.remote);
        }
        Some(entry)
    }

    fn evict_one(&mut self) -> Option<IpEndpoint> {
        let victim = self
            .by_tun
            .iter()
            .filter(|(_, entry)| !entry.replied)
            .min_by_key(|(_, entry)| entry.last_active)
            .or_else(|| {
                self.by_tun
                    .iter()
                    .filter(|(_, entry)| entry.is_quic)
                    .min_by_key(|(_, entry)| entry.last_active)
            })
            .or_else(|| {
                self.by_tun
                    .iter()
                    .min_by_key(|(_, entry)| entry.last_active)
            })
            .map(|(tun_target, _)| *tun_target)?;
        self.remove_target(&victim);
        Some(victim)
    }

    fn insert(
        &mut self,
        tun_target: IpEndpoint,
        remote: SocketAddr,
        now: Instant,
        budget: Budget,
        max_dests: usize,
    ) -> InsertOutcome {
        if self.closed {
            return InsertOutcome::PortClosed;
        }
        let mut evicted_count = 0usize;
        if self
            .by_remote
            .get(&remote)
            .is_some_and(|&existing| existing != tun_target)
        {
            self.expire(now, budget);
            if self
                .by_remote
                .get(&remote)
                .is_some_and(|&existing| existing != tun_target)
            {
                return InsertOutcome::RemoteCollision;
            }
        }
        let is_new = !self.by_tun.contains_key(&tun_target);
        if is_new && self.by_tun.len() >= max_dests {
            self.expire(now, budget);
            while self.by_tun.len() >= max_dests {
                if self.evict_one().is_none() {
                    break;
                }
                evicted_count += 1;
            }
        }
        if let Some(old) = self.by_tun.insert(
            tun_target,
            DestEntry {
                tun_target,
                remote,
                last_active: now,
                replied: false,
                is_quic: tun_target.port == 443,
            },
        ) && old.remote != remote
            && self.by_remote.get(&old.remote) == Some(&tun_target)
        {
            self.by_remote.remove(&old.remote);
        }
        self.by_remote.insert(remote, tun_target);
        InsertOutcome::Inserted {
            is_new,
            evicted_count,
        }
    }

    fn eviction_rank(&self, now: Instant, fallback_active: Instant) -> Option<(u8, Instant)> {
        if self.by_tun.is_empty() {
            return Some((0, fallback_active));
        }
        let any_replied = self.by_tun.values().any(|entry| entry.replied);
        let all_quic = self.by_tun.values().all(|entry| entry.is_quic);
        let last_active = self
            .by_tun
            .values()
            .map(|entry| entry.last_active)
            .max()
            .unwrap_or(fallback_active);
        let idle = now.saturating_duration_since(last_active);
        if !any_replied && idle >= UNREPLIED_EVICT_AFTER {
            Some((0, last_active))
        } else if any_replied && all_quic && idle >= QUIC_IDLE_EVICT_AFTER {
            Some((2, last_active))
        } else if any_replied && idle >= IDLE_EVICT_AFTER {
            Some((3, last_active))
        } else {
            None
        }
    }
}

fn family_matches(source: IpAddress, peer: IpAddr) -> bool {
    matches!(
        (source, peer),
        (IpAddress::Ipv4(_), IpAddr::V4(_)) | (IpAddress::Ipv6(_), IpAddr::V6(_))
    )
}

fn try_recv_from_datagram(socket: &tokio::net::UdpSocket) -> io::Result<(SocketAddr, Vec<u8>)> {
    crate::UDP_RECV_SCRATCH.with(|cell| {
        let mut buf = cell.borrow_mut();
        if buf.len() < 65535 {
            buf.resize(65535, 0);
        }
        let (n, peer) = socket.try_recv_from(&mut buf)?;
        Ok((peer, buf[..n].to_vec()))
    })
}

/// Unbound OS `UdpSocket` adapted to [`Datagram`] so [`traffic::PacketSession`]
/// handles cancellation and exact `core.upload` / `core.download` / ledger
/// accounting without per-packet `Target` string allocations.
struct UnboundDirectSocket {
    socket: tokio::net::UdpSocket,
    send_remote: StdMutex<Option<SocketAddr>>,
    last_peer: StdMutex<Option<SocketAddr>>,
}

impl UnboundDirectSocket {
    fn new(socket: tokio::net::UdpSocket) -> Self {
        Self {
            socket,
            send_remote: StdMutex::new(None),
            last_peer: StdMutex::new(None),
        }
    }

    fn set_send_remote(&self, remote: SocketAddr) {
        *self.send_remote.lock().unwrap() = Some(remote);
    }

    fn take_last_peer(&self) -> Option<SocketAddr> {
        self.last_peer.lock().unwrap().take()
    }
}

#[async_trait]
impl Datagram for UnboundDirectSocket {
    async fn send(&self, _target: &Target, bytes: &[u8]) -> Result<()> {
        let remote = self
            .send_remote
            .lock()
            .unwrap()
            .context("direct UDP send_to missing destination")?;
        self.socket.send_to(bytes, remote).await?;
        Ok(())
    }

    async fn recv(&self) -> Result<(Target, Vec<u8>)> {
        loop {
            self.socket.readable().await?;
            match try_recv_from_datagram(&self.socket) {
                Ok((peer, payload)) => {
                    *self.last_peer.lock().unwrap() = Some(peer);
                    return Ok((
                        Target {
                            host: String::new(),
                            port: 0,
                        },
                        payload,
                    ));
                }
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock
                            | io::ErrorKind::Interrupted
                            | io::ErrorKind::ConnectionReset
                            | io::ErrorKind::ConnectionRefused
                    ) =>
                {
                    continue;
                }
                Err(error) => return Err(error.into()),
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn direct_port_task(
    core: Arc<Core>,
    key: DirectSocketKey,
    generation: u64,
    budget: Budget,
    raw_socket: Arc<UnboundDirectSocket>,
    session: traffic::PacketSession,
    dests: Arc<StdMutex<PortDestinations>>,
    wake_idle: Arc<Notify>,
    mut uplink_rx: mpsc::Receiver<(SocketAddr, Vec<u8>)>,
    replies: mpsc::Sender<Reply>,
    drops: Arc<Drops>,
) -> Result<()> {
    let cancel = session.tracker.cancel();
    let empty_target = Target {
        host: String::new(),
        port: 0,
    };

    let send = async {
        while let Some((remote, packet)) = uplink_rx.recv().await {
            raw_socket.set_send_remote(remote);
            let res = session.send(&empty_target, &packet).await;
            INGRESS_POOL.put(packet);
            if let Err(error) = res {
                if cancel.is_cancelled() {
                    return Ok::<(), anyhow::Error>(());
                }
                tracing::debug!(%remote, %error, "direct UDP send_to failed");
            }
        }
        Ok::<(), anyhow::Error>(())
    };

    let recv = async {
        loop {
            match session.recv().await {
                Ok((_, payload)) => {
                    let Some(peer) = raw_socket.take_last_peer() else {
                        continue;
                    };
                    let now = Instant::now();
                    let reply_target = {
                        let mut guard = dests.lock().unwrap();
                        if let Some(&tun_target) = guard.by_remote.get(&peer) {
                            if let Some(entry) = guard.by_tun.get_mut(&tun_target) {
                                entry.last_active = now;
                                entry.replied = true;
                            }
                            Some(tun_target)
                        } else if family_matches(key.source.addr, peer.ip())
                            && !is_non_unicast_udp_target(peer.ip().into())
                        {
                            Some(IpEndpoint::new(peer.ip().into(), peer.port()))
                        } else {
                            None
                        }
                    };
                    let Some(target) = reply_target else {
                        continue;
                    };
                    let flow = Flow {
                        source: key.source,
                        target,
                        tcp: false,
                    };
                    if replies
                        .try_send(Reply {
                            flow,
                            generation,
                            payload,
                            direct_key: Some(key),
                        })
                        .is_err()
                    {
                        drops.reply_full.fetch_add(1, Ordering::Relaxed);
                    }
                }
                Err(error) => {
                    if cancel.is_cancelled() {
                        return Ok::<(), anyhow::Error>(());
                    }
                    if error
                        .downcast_ref::<tokio::time::error::Elapsed>()
                        .is_some()
                    {
                        continue;
                    }
                    return Err(error);
                }
            }
        }
    };

    let idle = async {
        loop {
            let wait = {
                let mut guard = dests.lock().unwrap();
                let now = Instant::now();
                guard.expire(now, budget);
                match guard.next_expiry(now, budget) {
                    Some(remaining) => remaining,
                    None => {
                        guard.closed = true;
                        return Ok::<(), anyhow::Error>(());
                    }
                }
            };
            tokio::select! {
                _ = tokio::time::sleep(wait) => {}
                _ = wake_idle.notified() => {}
            }
        }
    };

    tokio::select! {
        biased;
        _ = core.stop.cancelled() => Ok(()),
        _ = cancel.cancelled() => Ok(()),
        result = send => result,
        result = recv => result,
        result = idle => result,
    }
}

struct DirectPortHandle {
    tx: mpsc::Sender<(SocketAddr, Vec<u8>)>,
    dests: Arc<StdMutex<PortDestinations>>,
    wake_idle: Arc<Notify>,
    task: tokio::task::AbortHandle,
    generation: u64,
    last_active: Instant,
}

pub(super) enum ReuseResult {
    Reused,
    RemoteCollision(VecDeque<Vec<u8>>),
    NeedNewPort(VecDeque<Vec<u8>>),
}

pub(super) struct DirectUdpTable {
    ports: HashMap<DirectSocketKey, DirectPortHandle>,
    /// Active `(ipv6, loopback)` socket keys per TUN source endpoint (at most 4,
    /// typically 1). Lookup goes directly through each port's live
    /// `PortDestinations` so background idle expiry can never leak stale keys.
    by_source: HashMap<IpEndpoint, Vec<DirectSocketKey>>,
    next_generation: u64,
    max_dests_per_port: usize,
}

impl DirectUdpTable {
    pub(super) fn new(max_dests_per_port: usize) -> Self {
        Self {
            ports: HashMap::new(),
            by_source: HashMap::new(),
            next_generation: 0,
            max_dests_per_port,
        }
    }

    pub(super) fn port_count(&self) -> usize {
        self.ports.len()
    }

    pub(super) fn destination_count(&self) -> usize {
        self.ports
            .values()
            .map(|port| port.dests.lock().unwrap().by_tun.len())
            .sum()
    }

    pub(super) fn has_source(&self, source: IpEndpoint) -> bool {
        self.by_source.contains_key(&source)
    }

    /// Fast-path uplink for an already-routed direct destination.
    /// Returns `true` if the datagram was handled (queued or dropped on full
    /// queue); `false` if the flow is not active and needs routing.
    pub(super) fn send_existing(
        &mut self,
        flow: &Flow,
        payload: &[u8],
        now: Instant,
        drops: &Drops,
    ) -> bool {
        let Some(keys) = self.by_source.get(&flow.source) else {
            return false;
        };
        let mut candidate_keys = [None; 4];
        let mut key_count = 0usize;
        for &key in keys {
            if key_count < candidate_keys.len() {
                candidate_keys[key_count] = Some(key);
                key_count += 1;
            }
        }
        let mut dead_keys = [None; 4];
        let mut dead_count = 0usize;
        let mut handled = false;
        for key in candidate_keys[..key_count].iter().flatten().copied() {
            let Some(port) = self.ports.get_mut(&key) else {
                dead_keys[dead_count] = Some(key);
                dead_count += 1;
                continue;
            };
            if port.tx.is_closed() {
                dead_keys[dead_count] = Some(key);
                dead_count += 1;
                continue;
            }
            let (port_closed, remote) = {
                let mut guard = port.dests.lock().unwrap();
                if guard.closed {
                    (true, None)
                } else if let Some(entry) = guard.by_tun.get_mut(&flow.target) {
                    entry.last_active = now;
                    (false, Some(entry.remote))
                } else {
                    (false, None)
                }
            };
            if port_closed {
                dead_keys[dead_count] = Some(key);
                dead_count += 1;
                continue;
            }
            let Some(remote) = remote else {
                continue;
            };
            match port.tx.try_reserve() {
                Ok(permit) => {
                    port.last_active = now;
                    permit.send((remote, INGRESS_POOL.take_slice(payload)));
                    handled = true;
                    break;
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    dead_keys[dead_count] = Some(key);
                    dead_count += 1;
                }
                Err(mpsc::error::TrySendError::Full(_)) => {
                    port.last_active = now;
                    drops.input_full.fetch_add(1, Ordering::Relaxed);
                    handled = true;
                    break;
                }
            }
        }
        for key in dead_keys[..dead_count].iter().flatten() {
            self.remove_port(key);
        }
        handled
    }

    /// Attempts to register `flow -> remote` on an existing per-source socket
    /// and flush its buffered opening burst.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn try_reuse_port(
        &mut self,
        flow: Flow,
        route: &UdpRoute,
        remote: SocketAddr,
        mut packets: VecDeque<Vec<u8>>,
        now: Instant,
        budget: Budget,
        drops: &Drops,
    ) -> ReuseResult {
        let key = DirectSocketKey::for_remote(flow.source, remote);
        let outcome = {
            let Some(port) = self.ports.get_mut(&key) else {
                return ReuseResult::NeedNewPort(packets);
            };
            if port.tx.is_closed() {
                InsertOutcome::PortClosed
            } else {
                port.dests.lock().unwrap().insert(
                    flow.target,
                    remote,
                    now,
                    budget,
                    self.max_dests_per_port,
                )
            }
        };
        match outcome {
            InsertOutcome::Inserted {
                is_new,
                evicted_count,
            } => {
                if evicted_count > 0 {
                    drops
                        .evicted
                        .fetch_add(evicted_count as u64, Ordering::Relaxed);
                }
                if let Some(port) = self.ports.get_mut(&key) {
                    port.last_active = now;
                    if is_new {
                        port.wake_idle.notify_one();
                    }
                    let source = flow.source.to_string();
                    if route.route_target.ip().is_none() {
                        Core::log_connection("UDP", &source, &route.route_target, &route.decision);
                    } else {
                        tracing::debug!(
                            source = %source,
                            target = %route.route_target,
                            %remote,
                            rule = %route.decision.rule,
                            "multiplexed direct UDP destination"
                        );
                    }
                    flush_packets(&port.tx, remote, &mut packets, drops);
                } else {
                    recycle_packets(packets);
                }
                ReuseResult::Reused
            }
            InsertOutcome::RemoteCollision => ReuseResult::RemoteCollision(packets),
            InsertOutcome::PortClosed => {
                self.remove_port(&key);
                ReuseResult::NeedNewPort(packets)
            }
        }
    }

    /// Opens a new per-source unbound OS `UdpSocket` and spawns its single
    /// multiplexer task.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn open_port(
        &mut self,
        core: &Arc<Core>,
        flow: Flow,
        route: UdpRoute,
        remote: SocketAddr,
        mut packets: VecDeque<Vec<u8>>,
        now: Instant,
        budget: Budget,
        replies: &mpsc::Sender<Reply>,
        drops: &Arc<Drops>,
        tasks: &mut JoinSet<TaskDone>,
    ) -> Result<()> {
        let key = DirectSocketKey::for_remote(flow.source, remote);
        let bind = if remote.is_ipv4() {
            SocketAddr::from(([0, 0, 0, 0], 0))
        } else {
            SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))
        };
        let socket =
            match core.bind_direct_udp_avoiding_port(bind, Some(remote), Some(flow.source.port)) {
                Ok(socket) => socket,
                Err(error) => {
                    recycle_packets(packets);
                    return Err(error);
                }
            };
        if let Ok(local) = socket.local_addr() {
            tracing::info!(
                "[OUTBOUND/UDP] {} --> {} using DIRECT for {}",
                local,
                remote,
                route.destination
            );
        }
        let source = flow.source.to_string();
        Core::log_connection("UDP", &source, &route.route_target, &route.decision);
        let routed = Routed::new(&route.decision, &source);
        let tracker = match traffic::Tracker::new(core.clone(), route.route_target, routed, "udp") {
            Ok(tracker) => tracker,
            Err(error) => {
                recycle_packets(packets);
                return Err(error);
            }
        };
        let raw_socket = Arc::new(UnboundDirectSocket::new(socket));
        let session = traffic::PacketSession {
            inner: raw_socket.clone(),
            tracker,
        };
        let mut initial_dests = PortDestinations::default();
        initial_dests.insert(flow.target, remote, now, budget, self.max_dests_per_port);
        let dests = Arc::new(StdMutex::new(initial_dests));
        let wake_idle = Arc::new(Notify::new());
        let (tx, uplink_rx) = mpsc::channel(budget.udp_queue.max(64));

        self.next_generation += 1;
        let generation = self.next_generation;
        let task = tasks.spawn({
            let core = core.clone();
            let dests = dests.clone();
            let wake_idle = wake_idle.clone();
            let replies = replies.clone();
            let drops = drops.clone();
            async move {
                let result = direct_port_task(
                    core, key, generation, budget, raw_socket, session, dests, wake_idle,
                    uplink_rx, replies, drops,
                )
                .await;
                TaskDone::DirectPort {
                    key,
                    generation,
                    result,
                }
            }
        });

        flush_packets(&tx, remote, &mut packets, drops);
        if let Some(old) = self.ports.insert(
            key,
            DirectPortHandle {
                tx,
                dests,
                wake_idle,
                task,
                generation,
                last_active: now,
            },
        ) {
            old.task.abort();
        } else {
            let keys = self.by_source.entry(key.source).or_default();
            if !keys.contains(&key) {
                keys.push(key);
            }
        }
        Ok(())
    }

    pub(super) fn superseded(&self, key: DirectSocketKey, generation: u64) -> bool {
        self.ports
            .get(&key)
            .is_some_and(|port| port.generation != generation)
    }

    pub(super) fn touch_reply(&mut self, key: DirectSocketKey, generation: u64, now: Instant) {
        if let Some(port) = self.ports.get_mut(&key)
            && port.generation == generation
        {
            port.last_active = now;
        }
    }

    pub(super) fn port_ended(&mut self, key: DirectSocketKey, generation: u64) -> bool {
        if self
            .ports
            .get(&key)
            .is_none_or(|port| port.generation != generation)
        {
            return false;
        }
        self.remove_port(&key);
        true
    }

    fn remove_port(&mut self, key: &DirectSocketKey) -> Option<DirectPortHandle> {
        let port = self.ports.remove(key);
        if let Some(keys) = self.by_source.get_mut(&key.source) {
            keys.retain(|existing| existing != key);
            if keys.is_empty() {
                self.by_source.remove(&key.source);
            }
        }
        port
    }

    fn find_global_victim_with_rank(&self, now: Instant) -> Option<(u8, Instant, DirectSocketKey)> {
        self.ports
            .iter()
            .filter_map(|(&key, port)| {
                let (tier, active) = port
                    .dests
                    .lock()
                    .unwrap()
                    .eviction_rank(now, port.last_active)?;
                Some((tier, active, key))
            })
            .min_by_key(|(tier, active, _)| (*tier, *active))
    }

    pub(super) fn peek_global_victim(&self, now: Instant) -> Option<(u8, Instant)> {
        self.find_global_victim_with_rank(now)
            .map(|(tier, active, _)| (tier, active))
    }

    pub(super) fn evict_global(&mut self, now: Instant) -> bool {
        let Some((_, _, key)) = self.find_global_victim_with_rank(now) else {
            return false;
        };
        if let Some(removed) = self.remove_port(&key) {
            removed.task.abort();
            return true;
        }
        false
    }

    /// Purges stale destinations under memory pressure, closing any port whose
    /// destinations all became stale. Returns the number of ports closed.
    pub(super) fn purge_stale(&mut self, now: Instant, max_idle: Duration) -> usize {
        let mut empty_ports = Vec::new();
        for (&key, port) in &self.ports {
            let mut guard = port.dests.lock().unwrap();
            guard.purge_stale(now, max_idle);
            if guard.by_tun.is_empty() {
                guard.closed = true;
                empty_ports.push(key);
            }
        }
        let closed = empty_ports.len();
        for key in empty_ports {
            if let Some(removed) = self.remove_port(&key) {
                removed.task.abort();
            }
        }
        closed
    }

    /// Aborts every per-source direct UDP port. Returns how many ports were
    /// released.
    pub(super) fn purge(&mut self) -> usize {
        let count = self.ports.len();
        for (_, port) in self.ports.drain() {
            port.task.abort();
        }
        self.by_source.clear();
        count
    }
}

fn flush_packets(
    tx: &mpsc::Sender<(SocketAddr, Vec<u8>)>,
    remote: SocketAddr,
    packets: &mut VecDeque<Vec<u8>>,
    drops: &Drops,
) {
    while let Some(packet) = packets.pop_front() {
        match tx.try_reserve() {
            Ok(permit) => permit.send((remote, packet)),
            Err(_) => {
                INGRESS_POOL.put(packet);
                drops.input_full.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}

pub(super) fn recycle_packets(packets: VecDeque<Vec<u8>>) {
    for packet in packets {
        INGRESS_POOL.put(packet);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn target(last: u8, port: u16) -> IpEndpoint {
        IpEndpoint::new(IpAddress::v4(203, 0, 113, last), port)
    }

    fn remote(last: u8, port: u16) -> SocketAddr {
        SocketAddr::from(([203, 0, 113, last], port))
    }

    #[tokio::test(start_paused = true)]
    async fn destinations_enforce_bounds_fake_ip_collision_and_quic_idle() {
        let t0 = Instant::now();
        let budget = Budget::HOSTED;
        let mut dests = PortDestinations::default();

        // Insert 2 destinations into a cap of 2: unreplied + replied QUIC.
        assert!(matches!(
            dests.insert(target(1, 443), remote(1, 443), t0, budget, 2),
            InsertOutcome::Inserted {
                is_new: true,
                evicted_count: 0,
                ..
            }
        ));
        assert!(matches!(
            dests.insert(target(2, 5004), remote(2, 5004), t0, budget, 2),
            InsertOutcome::Inserted {
                is_new: true,
                evicted_count: 0,
                ..
            }
        ));
        dests.by_tun.get_mut(&target(2, 5004)).unwrap().replied = true;

        // Inserting a 3rd destination evicts the unreplied one (target 1) before replied target 2.
        let outcome = dests.insert(
            target(3, 443),
            remote(3, 443),
            t0 + Duration::from_secs(1),
            budget,
            2,
        );
        assert!(matches!(
            outcome,
            InsertOutcome::Inserted {
                is_new: true,
                evicted_count: 1,
            }
        ));
        assert!(!dests.by_tun.contains_key(&target(1, 443)));
        assert!(dests.by_tun.contains_key(&target(2, 5004)));
        assert!(dests.by_tun.contains_key(&target(3, 443)));

        // Fake-IP collision: a different tun_target resolving to the same active remote returns RemoteCollision.
        assert!(matches!(
            dests.insert(
                IpEndpoint::new(IpAddress::v4(198, 18, 0, 99), 443),
                remote(3, 443),
                t0 + Duration::from_secs(1),
                budget,
                2,
            ),
            InsertOutcome::RemoteCollision
        ));

        // Replied QUIC/443 expires at hosted udp_quic_idle (30s) while replied non-443 stays alive until 60s.
        dests.by_tun.get_mut(&target(3, 443)).unwrap().replied = true;
        assert_eq!(dests.expire(t0 + Duration::from_secs(31), budget), 1);
        assert!(!dests.by_tun.contains_key(&target(3, 443)));
        assert!(dests.by_tun.contains_key(&target(2, 5004)));
        assert_eq!(dests.expire(t0 + Duration::from_secs(60), budget), 1);
        assert!(dests.by_tun.is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn eviction_rank_prioritizes_quic_over_non_quic_replied_port() {
        let t0 = Instant::now();
        let mut quic_port = PortDestinations::default();
        quic_port.insert(target(1, 443), remote(1, 443), t0, Budget::HOSTED, 128);
        quic_port.by_tun.get_mut(&target(1, 443)).unwrap().replied = true;

        let mut voip_port = PortDestinations::default();
        voip_port.insert(target(2, 5004), remote(2, 5004), t0, Budget::HOSTED, 128);
        voip_port.by_tun.get_mut(&target(2, 5004)).unwrap().replied = true;

        let t6 = t0 + QUIC_IDLE_EVICT_AFTER;
        assert_eq!(quic_port.eviction_rank(t6, t0), Some((2, t0)));
        assert_eq!(voip_port.eviction_rank(t6, t0), None);

        let t15 = t0 + IDLE_EVICT_AFTER;
        assert_eq!(voip_port.eviction_rank(t15, t0), Some((3, t0)));
    }

    #[tokio::test(start_paused = true)]
    async fn idle_expired_destinations_do_not_leak_counts_and_closed_port_is_cleaned() {
        let t0 = Instant::now();
        let budget = Budget::HOSTED;
        let source = IpEndpoint::new(IpAddress::v4(10, 0, 0, 2), 54321);
        let key = DirectSocketKey::for_remote(source, remote(1, 5004));
        let mut dests = PortDestinations::default();
        dests.insert(target(1, 5004), remote(1, 5004), t0, budget, 128);
        dests.insert(target(2, 443), remote(2, 443), t0, budget, 128);
        dests.by_tun.get_mut(&target(1, 5004)).unwrap().replied = true;
        let dests = Arc::new(StdMutex::new(dests));
        let (tx, mut rx) = mpsc::channel(4);
        let task = tokio::spawn(std::future::pending::<()>()).abort_handle();
        let mut table = DirectUdpTable::new(128);
        table.ports.insert(
            key,
            DirectPortHandle {
                tx,
                dests: dests.clone(),
                wake_idle: Arc::new(Notify::new()),
                task,
                generation: 1,
                last_active: t0,
            },
        );
        table.by_source.insert(source, vec![key]);
        assert_eq!(table.destination_count(), 2);

        // Background idle expiry drops unreplied target(2, 443) while port stays alive.
        let t1 = t0 + budget.udp_unreplied_idle;
        assert_eq!(dests.lock().unwrap().expire(t1, budget), 1);
        assert_eq!(table.destination_count(), 1);
        assert_eq!(table.port_count(), 1);

        let drops = Drops::default();
        let expired_flow = Flow {
            source,
            target: target(2, 443),
            tcp: false,
        };
        let live_flow = Flow {
            source,
            target: target(1, 5004),
            tcp: false,
        };
        assert!(!table.send_existing(&expired_flow, b"old", t1, &drops));
        assert!(table.send_existing(&live_flow, b"live", t1, &drops));
        let (sent_remote, sent_payload) = rx.try_recv().unwrap();
        assert_eq!(sent_remote, remote(1, 5004));
        assert_eq!(sent_payload, b"live");
        INGRESS_POOL.put(sent_payload);

        // If the task closes its receiver before port_ended runs, send_existing
        // removes the dead port and returns false without bumping input_full.
        drop(rx);
        assert!(!table.send_existing(&live_flow, b"after-close", t1, &drops));
        assert_eq!(drops.input_full.load(Ordering::Relaxed), 0);
        assert_eq!(table.port_count(), 0);
        assert_eq!(table.destination_count(), 0);
        assert!(!table.has_source(source));
    }

    #[tokio::test]
    async fn resolve_udp_cancels_when_core_stops() {
        let core = Core::new(
            clyntis_config::Config::parse(b"rules: ['MATCH,DIRECT']\n").unwrap(),
            Arc::new(clyntis_platform::DefaultHooks),
        )
        .unwrap();
        core.stop.cancel();
        let flow = Flow {
            source: IpEndpoint::new(IpAddress::v4(10, 0, 0, 2), 54321),
            target: target(1, 443),
            tcp: false,
        };
        let err = resolve_udp(core, flow, None).await.err().unwrap();
        assert!(
            err.to_string().contains("core stopped"),
            "unexpected error: {err:#}"
        );
    }
}
