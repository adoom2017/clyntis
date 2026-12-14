//! Native OS-kernel TCP NAT loopback stack (`system` / `mixed` TUN mode).
//!
//! Instead of running a userspace TCP state machine (`smoltcp`) over raw IP
//! packets, outbound TCP packets from TUN clients are rewritten in-place
//! (with O(1) RFC 1624 incremental checksums) to target a local `TcpListener`
//! bound on the TUN interface address, and return packets from the kernel are
//! rewritten back to the original 4-tuple. Accepted OS `TcpStream`s feed
//! directly into `packet::tcp_session`.

use crate::packet::{
    Budget, Flow, TX_POOL, checksum, partial_sum, write_ipv4_header, write_ipv6_header,
};
use anyhow::{Context, Result};
use clyntis_platform::SystemTunAddrs;
use smoltcp::wire::{IpAddress, IpEndpoint, Ipv4Packet, Ipv6ExtHeader, Ipv6Packet, TcpPacket};
use socket2::{Domain, Protocol, Socket, Type};
use std::{
    collections::HashMap,
    hash::Hash,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6},
    sync::atomic::{AtomicU16, Ordering},
    time::Duration,
};
use tokio::{
    net::{TcpListener, TcpStream},
    time::Instant,
};

const NAT_PORT_MIN: u16 = 10_000;
const NAT_PORT_MAX: u16 = 65_535;

const TCP_FIN: u8 = 0x01;
const TCP_SYN: u8 = 0x02;
const TCP_RST: u8 = 0x04;
const TCP_ACK: u8 = 0x10;

const SYN_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const HOST_HANDSHAKE_GRACE: Duration = Duration::from_secs(2);
const ACTIVE_IDLE_TIMEOUT: Duration = Duration::from_secs(3600);
const FIN_CLOSING_TTL: Duration = Duration::from_secs(15);
const RST_CLOSING_TTL: Duration = Duration::from_secs(3);

/// RFC 1624 incremental Internet checksum updater.
pub(crate) struct ChecksumUpdater {
    sum: u32,
}

impl ChecksumUpdater {
    #[inline]
    pub(crate) fn new(old_check: u16) -> Self {
        let sum = if old_check == 0xffff {
            0xffff
        } else {
            (!old_check) as u32
        };
        Self { sum }
    }

    #[inline]
    pub(crate) fn sub_u16(&mut self, old: u16) {
        self.sum += (!old) as u32;
    }

    #[inline]
    pub(crate) fn add_u16(&mut self, new: u16) {
        self.sum += new as u32;
    }

    #[inline]
    pub(crate) fn sub_bytes(&mut self, bytes: &[u8]) {
        for pair in bytes.chunks_exact(2) {
            self.sub_u16(u16::from_be_bytes([pair[0], pair[1]]));
        }
    }

    #[inline]
    pub(crate) fn add_bytes(&mut self, bytes: &[u8]) {
        for pair in bytes.chunks_exact(2) {
            self.add_u16(u16::from_be_bytes([pair[0], pair[1]]));
        }
    }

    #[inline]
    pub(crate) fn finish(mut self) -> u16 {
        while (self.sum >> 16) != 0 {
            self.sum = (self.sum & 0xffff) + (self.sum >> 16);
        }
        !(self.sum as u16)
    }
}

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
struct FlowTuple<A> {
    client_ip: A,
    client_port: u16,
    target_ip: A,
    target_port: u16,
}

#[derive(Clone, Copy, Debug)]
enum NatState {
    Syn {
        first_seen: Instant,
        last_seen: Instant,
        retries: u8,
        fin_client: bool,
    },
    Active {
        last_seen: Instant,
        fin_client: bool,
        fin_kernel: bool,
    },
    Closing {
        since: Instant,
        rst: bool,
    },
}

struct NatEntry<A> {
    generation: u64,
    flow: FlowTuple<A>,
    state: NatState,
    task: Option<tokio::task::AbortHandle>,
}

struct TcpNatTable<A: Copy + Eq + Hash> {
    by_flow: HashMap<FlowTuple<A>, u16>,
    by_port: HashMap<u16, NatEntry<A>>,
    active_count: usize,
    next_port: u16,
    next_generation: u64,
    max_active: usize,
    max_total: usize,
    path: ReturnPath,
}

#[derive(PartialEq)]
enum ReturnPath {
    Unconfirmed,
    Native,
    Userspace,
}

impl<A: Copy + Eq + Hash> TcpNatTable<A> {
    fn new(max_active: usize, verify_return_path: bool) -> Self {
        static PORT_CURSOR: AtomicU16 = AtomicU16::new(NAT_PORT_MIN);
        let max_total = (max_active.saturating_mul(4)).clamp(512, 16_384);
        let offset = PORT_CURSOR.fetch_add(257, Ordering::Relaxed);
        let span = (NAT_PORT_MAX - NAT_PORT_MIN) + 1;
        let next_port = NAT_PORT_MIN + (offset.wrapping_sub(NAT_PORT_MIN) % span);
        Self {
            by_flow: HashMap::new(),
            by_port: HashMap::new(),
            active_count: 0,
            next_port,
            next_generation: 1,
            max_active,
            max_total,
            path: if verify_return_path {
                ReturnPath::Unconfirmed
            } else {
                ReturnPath::Native
            },
        }
    }

    fn alloc_generation(&mut self) -> u64 {
        let generation = self.next_generation;
        self.next_generation = self.next_generation.wrapping_add(1).max(1);
        generation
    }

    fn use_userspace(
        &mut self,
        flow: &FlowTuple<A>,
        syn: bool,
        now: Instant,
        family: &str,
    ) -> bool {
        if self.path == ReturnPath::Unconfirmed && syn
            && self.by_flow.get(flow).and_then(|port| self.by_port.get(port)).is_some_and(|entry|
                matches!(entry.state, NatState::Syn { first_seen, retries, .. } if retries >= 1 && now.saturating_duration_since(first_seen) >= HOST_HANDSHAKE_GRACE))
        {
            // Repeated SYNs failed to elicit a kernel SYN-ACK on this family.
            let pending = self.clear_all();
            self.path = ReturnPath::Userspace;
            tracing::warn!(family, pending, "TUN listener returned no SYN-ACK; using userspace TCP");
        }
        self.path == ReturnPath::Userspace
    }

    fn allocate_port(&mut self) -> Option<u16> {
        if self.by_port.len() >= self.max_total {
            // Evict the oldest Closing entry to make room before refusing.
            let oldest_closing = self
                .by_port
                .iter()
                .filter_map(|(&port, entry)| match entry.state {
                    NatState::Closing { since, .. } => Some((since, port)),
                    _ => None,
                })
                .min_by_key(|(since, _)| *since)
                .map(|(_, port)| port);
            if let Some(port) = oldest_closing
                && let Some(entry) = self.by_port.remove(&port)
                && self.by_flow.get(&entry.flow) == Some(&port)
            {
                self.by_flow.remove(&entry.flow);
            }
            if self.by_port.len() >= self.max_total {
                return None;
            }
        }
        let span = (NAT_PORT_MAX - NAT_PORT_MIN) as usize + 1;
        for _ in 0..span {
            let port = self.next_port;
            self.next_port = if self.next_port == NAT_PORT_MAX {
                NAT_PORT_MIN
            } else {
                self.next_port + 1
            };
            if !self.by_port.contains_key(&port) {
                return Some(port);
            }
        }
        None
    }

    fn accept_port(&mut self, nat_port: u16, now: Instant) -> Option<(u64, FlowTuple<A>)> {
        let entry = self.by_port.get_mut(&nat_port)?;
        let NatState::Syn { fin_client, .. } = entry.state else {
            return None;
        };
        entry.state = NatState::Active {
            last_seen: now,
            fin_client,
            fin_kernel: false,
        };
        self.path = ReturnPath::Native;
        Some((entry.generation, entry.flow))
    }

    fn attach_task(&mut self, nat_port: u16, generation: u64, handle: tokio::task::AbortHandle) {
        if let Some(entry) = self.by_port.get_mut(&nat_port)
            && entry.generation == generation
            && matches!(entry.state, NatState::Active { .. })
        {
            entry.task = Some(handle);
        } else {
            handle.abort();
        }
    }

    fn session_finished(&mut self, nat_port: u16, generation: u64, now: Instant) {
        let Some(entry) = self.by_port.get_mut(&nat_port) else {
            return;
        };
        if entry.generation != generation {
            return;
        }
        entry.task = None;
        if matches!(entry.state, NatState::Syn { .. } | NatState::Active { .. }) {
            self.active_count = self.active_count.saturating_sub(1);
            // Keep `by_flow` intact during the short Closing grace period so trailing
            // client FIN/ACK packets still translate to the kernel; a new SYN detaches it.
            entry.state = NatState::Closing {
                since: now,
                rst: false,
            };
        }
    }

    fn mark_fin_closing(&mut self, nat_port: u16, now: Instant) {
        let Some(entry) = self.by_port.get_mut(&nat_port) else {
            return;
        };
        if matches!(entry.state, NatState::Active { .. }) {
            self.active_count = self.active_count.saturating_sub(1);
            entry.state = NatState::Closing {
                since: now,
                rst: false,
            };
        }
    }

    fn mark_closing(&mut self, nat_port: u16, now: Instant, rst: bool) {
        let Some(entry) = self.by_port.get_mut(&nat_port) else {
            return;
        };
        if let Some(task) = entry.task.take() {
            task.abort();
        }
        if matches!(entry.state, NatState::Syn { .. } | NatState::Active { .. }) {
            self.active_count = self.active_count.saturating_sub(1);
        }
        entry.state = NatState::Closing { since: now, rst };
        if self.by_flow.get(&entry.flow) == Some(&nat_port) {
            self.by_flow.remove(&entry.flow);
        }
    }

    fn rollback_new_syn(&mut self, nat_port: u16, generation: u64) {
        let should_remove = self.by_port.get(&nat_port).is_some_and(|entry| {
            entry.generation == generation && matches!(entry.state, NatState::Syn { .. })
        });
        if should_remove && let Some(entry) = self.by_port.remove(&nat_port) {
            self.active_count = self.active_count.saturating_sub(1);
            if self.by_flow.get(&entry.flow) == Some(&nat_port) {
                self.by_flow.remove(&entry.flow);
            }
        }
    }

    fn expire(&mut self, now: Instant) {
        let mut active_count = self.active_count;
        let by_flow = &mut self.by_flow;
        self.by_port.retain(|&port, entry| {
            let expired = match entry.state {
                NatState::Syn { last_seen, .. } => {
                    now.saturating_duration_since(last_seen) >= SYN_IDLE_TIMEOUT
                }
                NatState::Active { last_seen, .. } => {
                    now.saturating_duration_since(last_seen) >= ACTIVE_IDLE_TIMEOUT
                }
                NatState::Closing { since, rst } => {
                    let ttl = if rst {
                        RST_CLOSING_TTL
                    } else {
                        FIN_CLOSING_TTL
                    };
                    now.saturating_duration_since(since) >= ttl
                }
            };
            if expired {
                if let Some(task) = entry.task.take() {
                    task.abort();
                }
                if matches!(entry.state, NatState::Syn { .. } | NatState::Active { .. }) {
                    active_count = active_count.saturating_sub(1);
                }
                if by_flow.get(&entry.flow) == Some(&port) {
                    by_flow.remove(&entry.flow);
                }
            }
            !expired
        });
        self.active_count = active_count;
    }

    fn clear_all(&mut self) -> usize {
        let count = self.active_count;
        for entry in self.by_port.values_mut() {
            if let Some(task) = entry.task.take() {
                task.abort();
            }
        }
        self.by_port.clear();
        self.by_flow.clear();
        self.active_count = 0;
        count
    }
}

pub(crate) enum PacketAction {
    /// Incoming packet was a new SYN that was rewritten in-place for the local listener.
    NewSynRewritten {
        ipv6: bool,
        nat_port: u16,
        generation: u64,
    },
    /// Packet belongs to a NAT flow and was rewritten in-place.
    ForwardRewritten,
    /// Incoming SYN was refused (memory guard or table limit); send RST+ACK back.
    RefusedSyn(Vec<u8>),
    /// Stale/orphan non-SYN packet; send RST back.
    SendControl(Vec<u8>),
    /// Drop packet silently (e.g. malformed, fragmented TCP, or RST to unknown flow).
    Drop,
    /// Not TCP (UDP, ICMP, etc.) — pass through to existing handlers.
    PassThrough,
}

pub(crate) struct SystemTcp {
    addrs: SystemTunAddrs,
    keepalive_idle_secs: u64,
    listener_v4: Option<TcpListener>,
    port_v4: u16,
    nat4: TcpNatTable<Ipv4Addr>,
    listener_v6: Option<TcpListener>,
    port_v6: u16,
    nat6: TcpNatTable<Ipv6Addr>,
}

impl SystemTcp {
    pub(crate) async fn bind(
        addrs: SystemTunAddrs,
        enable_ipv6: bool,
        budget: Budget,
    ) -> Result<Self> {
        let bind_v4 = if addrs.bind_unspecified {
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0))
        } else {
            SocketAddr::V4(SocketAddrV4::new(addrs.local_v4, 0))
        };
        let listener_v4 =
            bind_tcp_listener(bind_v4, false, addrs.tun_index, addrs.tun_name.as_deref())
                .await
                .with_context(|| format!("cannot bind system TCP IPv4 listener on {bind_v4}"))?;
        let port_v4 = listener_v4.local_addr()?.port();

        let (listener_v6, port_v6) = if enable_ipv6 {
            let bind_v6 = if addrs.bind_unspecified {
                SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, 0, 0, 0))
            } else {
                SocketAddr::V6(SocketAddrV6::new(addrs.local_v6, 0, 0, 0))
            };
            match bind_tcp_listener(bind_v6, true, addrs.tun_index, addrs.tun_name.as_deref()).await
            {
                Ok(listener) => {
                    let port = listener.local_addr()?.port();
                    (Some(listener), port)
                }
                Err(error) => {
                    tracing::warn!(%error, "cannot bind system TCP IPv6 listener; IPv6 TCP will use smoltcp");
                    (None, 0)
                }
            }
        } else {
            (None, 0)
        };

        let mut nat6 = TcpNatTable::new(budget.max_tcp, addrs.verify_return_path);
        if listener_v6.is_none() {
            nat6.path = ReturnPath::Userspace;
        }
        let nat4 = TcpNatTable::new(budget.max_tcp, addrs.verify_return_path);
        let keepalive_idle_secs = if budget.max_tcp == Budget::HOSTED.max_tcp {
            300
        } else {
            60
        };

        Ok(Self {
            addrs,
            keepalive_idle_secs,
            listener_v4: Some(listener_v4),
            port_v4,
            nat4,
            listener_v6,
            port_v6,
            nat6,
        })
    }

    pub(crate) fn port_v4(&self) -> u16 {
        self.port_v4
    }

    pub(crate) fn port_v6(&self) -> u16 {
        self.port_v6
    }

    pub(crate) fn listener_v4(&self) -> Option<&TcpListener> {
        self.listener_v4.as_ref()
    }

    pub(crate) fn listener_v6(&self) -> Option<&TcpListener> {
        self.listener_v6.as_ref()
    }

    pub(crate) fn is_exhausted(&self) -> bool {
        self.listener_v4.is_none() && self.listener_v6.is_none()
    }

    pub(crate) fn telemetry_mode(&self) -> u32 {
        if self.nat4.path == ReturnPath::Native || self.nat6.path == ReturnPath::Native {
            5
        } else if self.is_exhausted() || self.nat4.path == ReturnPath::Userspace {
            6
        } else {
            4
        }
    }

    pub(crate) fn active_count(&self) -> usize {
        self.nat4.active_count + self.nat6.active_count
    }

    pub(crate) fn pending_handshakes(&self) -> usize {
        self.nat4
            .by_port
            .values()
            .map(|e| e.state)
            .chain(self.nat6.by_port.values().map(|e| e.state))
            .filter(|state| matches!(state, NatState::Syn { .. }))
            .count()
    }

    pub(crate) fn expire(&mut self, now: Instant) {
        self.nat4.expire(now);
        self.nat6.expire(now);
    }

    pub(crate) fn clear_all(&mut self) -> usize {
        self.nat4.clear_all() + self.nat6.clear_all()
    }

    pub(crate) fn attach_session_task(
        &mut self,
        ipv6: bool,
        nat_port: u16,
        generation: u64,
        handle: tokio::task::AbortHandle,
    ) {
        if ipv6 {
            self.nat6.attach_task(nat_port, generation, handle);
        } else {
            self.nat4.attach_task(nat_port, generation, handle);
        }
    }

    pub(crate) fn rollback_new_syn(&mut self, ipv6: bool, nat_port: u16, generation: u64) {
        if ipv6 {
            self.nat6.rollback_new_syn(nat_port, generation);
        } else {
            self.nat4.rollback_new_syn(nat_port, generation);
        }
    }

    pub(crate) fn session_finished(
        &mut self,
        ipv6: bool,
        nat_port: u16,
        generation: u64,
        now: Instant,
    ) {
        if ipv6 {
            self.nat6.session_finished(nat_port, generation, now);
        } else {
            self.nat4.session_finished(nat_port, generation, now);
        }
    }

    pub(crate) fn accept_v4(
        &mut self,
        stream: &TcpStream,
        peer: SocketAddr,
        now: Instant,
    ) -> Option<(u16, u64, Flow)> {
        let _ = stream.set_nodelay(true);
        let _ = clyntis_platform::configure_tcp_keepalive(stream, self.keepalive_idle_secs);
        let SocketAddr::V4(peer_v4) = peer else {
            return None;
        };
        let ip_ok = *peer_v4.ip() == self.addrs.peer_v4
            || (self.addrs.loopback_test && peer_v4.ip().is_loopback());
        if !ip_ok {
            return None;
        }
        if self.addrs.bind_unspecified
            && !self.addrs.loopback_test
            && stream
                .local_addr()
                .ok()
                .is_none_or(|local| local.ip() != IpAddr::V4(self.addrs.local_v4))
        {
            return None;
        }
        let nat_port = peer_v4.port();
        let (generation, tuple) = self.nat4.accept_port(nat_port, now)?;
        Some((
            nat_port,
            generation,
            Flow {
                source: IpEndpoint::new(IpAddress::Ipv4(tuple.client_ip), tuple.client_port),
                target: IpEndpoint::new(IpAddress::Ipv4(tuple.target_ip), tuple.target_port),
                tcp: true,
            },
        ))
    }

    pub(crate) fn accept_v6(
        &mut self,
        stream: &TcpStream,
        peer: SocketAddr,
        now: Instant,
    ) -> Option<(u16, u64, Flow)> {
        let _ = stream.set_nodelay(true);
        let _ = clyntis_platform::configure_tcp_keepalive(stream, self.keepalive_idle_secs);
        let SocketAddr::V6(peer_v6) = peer else {
            return None;
        };
        let ip_ok = *peer_v6.ip() == self.addrs.peer_v6
            || (self.addrs.loopback_test && peer_v6.ip().is_loopback());
        if !ip_ok {
            return None;
        }
        if self.addrs.bind_unspecified
            && !self.addrs.loopback_test
            && stream
                .local_addr()
                .ok()
                .is_none_or(|local| local.ip() != IpAddr::V6(self.addrs.local_v6))
        {
            return None;
        }
        let nat_port = peer_v6.port();
        let (generation, tuple) = self.nat6.accept_port(nat_port, now)?;
        Some((
            nat_port,
            generation,
            Flow {
                source: IpEndpoint::new(IpAddress::Ipv6(tuple.client_ip), tuple.client_port),
                target: IpEndpoint::new(IpAddress::Ipv6(tuple.target_ip), tuple.target_port),
                tcp: true,
            },
        ))
    }

    pub(crate) fn process_packet(
        &mut self,
        pkt: &mut Vec<u8>,
        refuses_new_tcp: bool,
        now: Instant,
    ) -> PacketAction {
        let Some(&first) = pkt.first() else {
            return PacketAction::Drop;
        };
        match first >> 4 {
            4 => self.process_v4(pkt, refuses_new_tcp, now),
            6 => self.process_v6(pkt, refuses_new_tcp, now),
            _ => PacketAction::Drop,
        }
    }

    fn process_v4(
        &mut self,
        pkt: &mut Vec<u8>,
        refuses_new_tcp: bool,
        now: Instant,
    ) -> PacketAction {
        if pkt.len() < 20 {
            return PacketAction::Drop;
        }
        let ihl = ((pkt[0] & 0x0f) as usize) * 4;
        if ihl < 20 || pkt.len() < ihl {
            return PacketAction::Drop;
        }
        let total_len = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
        if total_len < ihl || total_len > pkt.len() {
            return PacketAction::Drop;
        }
        if pkt[9] == 1 {
            return self.translate_icmp_error_v4(pkt, ihl, total_len);
        }
        if pkt[9] != 6 {
            return PacketAction::PassThrough;
        }
        if self.listener_v4.is_none() {
            return PacketAction::PassThrough;
        }
        // Fragmented TCP packets are dropped rather than forwarded to smoltcp.
        let frag_field = u16::from_be_bytes([pkt[6], pkt[7]]);
        if (frag_field & 0x3fff) != 0 {
            return PacketAction::Drop;
        }
        if total_len < pkt.len() {
            pkt.truncate(total_len);
        }
        if total_len < ihl + 20 {
            return PacketAction::Drop;
        }
        let data_offset = ((pkt[ihl + 12] >> 4) as usize) * 4;
        if data_offset < 20 || ihl + data_offset > total_len {
            return PacketAction::Drop;
        }

        let src_ip = Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]);
        let dst_ip = Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]);
        let src_port = u16::from_be_bytes([pkt[ihl], pkt[ihl + 1]]);
        let dst_port = u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]]);
        if src_port == 0 || dst_port == 0 {
            return PacketAction::Drop;
        }
        let flags = pkt[ihl + 13];
        let is_fin = (flags & TCP_FIN) != 0;
        let is_rst = (flags & TCP_RST) != 0;
        let is_syn_only = (flags & (TCP_SYN | TCP_ACK | TCP_RST | TCP_FIN)) == TCP_SYN;

        // 1. Return packet from the local OS kernel listener back to the client.
        if src_ip == self.addrs.local_v4 && src_port == self.port_v4 && dst_ip == self.addrs.peer_v4
        {
            let Some(entry) = self.nat4.by_port.get(&dst_port) else {
                if is_rst {
                    return PacketAction::Drop;
                }
                let seq =
                    u32::from_be_bytes([pkt[ihl + 4], pkt[ihl + 5], pkt[ihl + 6], pkt[ihl + 7]]);
                let ack =
                    u32::from_be_bytes([pkt[ihl + 8], pkt[ihl + 9], pkt[ihl + 10], pkt[ihl + 11]]);
                let tcp_payload_len = total_len - ihl - data_offset;
                return match build_rst_v4(
                    dst_ip,
                    dst_port,
                    src_ip,
                    src_port,
                    flags,
                    seq,
                    ack,
                    tcp_payload_len,
                ) {
                    Some(rst) => PacketAction::SendControl(rst),
                    None => PacketAction::Drop,
                };
            };
            let flow = entry.flow;
            if flags & (TCP_SYN | TCP_ACK | TCP_RST) == TCP_SYN | TCP_ACK {
                self.nat4.path = ReturnPath::Native;
            }
            if is_rst {
                self.nat4.mark_closing(dst_port, now, true);
            } else {
                let mut both_fin = false;
                if let Some(entry) = self.nat4.by_port.get_mut(&dst_port) {
                    match &mut entry.state {
                        NatState::Syn { last_seen, .. } => {
                            *last_seen = now;
                        }
                        NatState::Active {
                            last_seen,
                            fin_client,
                            fin_kernel,
                        } => {
                            *last_seen = now;
                            if is_fin {
                                *fin_kernel = true;
                            }
                            both_fin = *fin_client && *fin_kernel;
                        }
                        NatState::Closing { .. } => {}
                    }
                }
                if both_fin {
                    self.nat4.mark_fin_closing(dst_port, now);
                }
            }
            rewrite_v4_tcp(
                pkt,
                ihl,
                flow.target_ip,
                flow.target_port,
                flow.client_ip,
                flow.client_port,
            );
            return PacketAction::ForwardRewritten;
        }

        // 2. Outbound packet from TUN client: drop invalid/looping addresses.
        if (dst_ip == self.addrs.local_v4 && dst_port == self.port_v4)
            || src_ip.is_multicast()
            || src_ip.is_broadcast()
            || src_ip.is_unspecified()
            || dst_ip.is_multicast()
            || dst_ip.is_broadcast()
            || dst_ip.is_unspecified()
        {
            return PacketAction::Drop;
        }

        let tuple = FlowTuple {
            client_ip: src_ip,
            client_port: src_port,
            target_ip: dst_ip,
            target_port: dst_port,
        };

        if self.nat4.use_userspace(&tuple, is_syn_only, now, "IPv4") {
            self.listener_v4 = None;
            self.port_v4 = 0;
            return PacketAction::PassThrough;
        }
        if let Some(&nat_port) = self.nat4.by_flow.get(&tuple) {
            let is_closing = self
                .nat4
                .by_port
                .get(&nat_port)
                .is_some_and(|e| matches!(e.state, NatState::Closing { .. }));
            if is_syn_only && is_closing {
                self.nat4.by_flow.remove(&tuple);
            } else {
                if is_rst {
                    let in_syn_or_active = self.nat4.by_port.get(&nat_port).is_some_and(|e| {
                        matches!(e.state, NatState::Syn { .. } | NatState::Active { .. })
                    });
                    if in_syn_or_active {
                        if !verify_v4_tcp_checksum(&pkt[..total_len], ihl, src_ip, dst_ip) {
                            return PacketAction::Drop;
                        }
                        self.nat4.mark_closing(nat_port, now, true);
                    }
                } else {
                    let mut both_fin = false;
                    let refresh_syn = self.nat4.path == ReturnPath::Native;
                    if let Some(entry) = self.nat4.by_port.get_mut(&nat_port) {
                        match &mut entry.state {
                            NatState::Active {
                                last_seen,
                                fin_client,
                                fin_kernel,
                            } => {
                                *last_seen = now;
                                if is_fin {
                                    *fin_client = true;
                                }
                                both_fin = *fin_client && *fin_kernel;
                            }
                            NatState::Syn {
                                last_seen,
                                retries,
                                fin_client,
                                ..
                            } => {
                                if refresh_syn {
                                    *last_seen = now;
                                } else if is_syn_only {
                                    *retries = retries.saturating_add(1);
                                }
                                if is_fin {
                                    *fin_client = true;
                                }
                            }
                            NatState::Closing { .. } => {}
                        }
                    }
                    if both_fin {
                        self.nat4.mark_fin_closing(nat_port, now);
                    }
                }
                rewrite_v4_tcp(
                    pkt,
                    ihl,
                    self.addrs.peer_v4,
                    nat_port,
                    self.addrs.local_v4,
                    self.port_v4,
                );
                return PacketAction::ForwardRewritten;
            }
        }

        if !is_syn_only {
            if is_rst {
                return PacketAction::Drop;
            }
            if !verify_v4_tcp_checksum(&pkt[..total_len], ihl, src_ip, dst_ip) {
                return PacketAction::Drop;
            }
            let seq = u32::from_be_bytes([pkt[ihl + 4], pkt[ihl + 5], pkt[ihl + 6], pkt[ihl + 7]]);
            let ack =
                u32::from_be_bytes([pkt[ihl + 8], pkt[ihl + 9], pkt[ihl + 10], pkt[ihl + 11]]);
            let tcp_payload_len = total_len - ihl - data_offset;
            return match build_rst_v4(
                dst_ip,
                dst_port,
                src_ip,
                src_port,
                flags,
                seq,
                ack,
                tcp_payload_len,
            ) {
                Some(rst) => PacketAction::SendControl(rst),
                None => PacketAction::Drop,
            };
        }

        // Verify incoming SYN L3 + L4 checksums before allocating NAT state.
        if !verify_v4_tcp_checksum(&pkt[..total_len], ihl, src_ip, dst_ip) {
            return PacketAction::Drop;
        }

        let seq = u32::from_be_bytes([pkt[ihl + 4], pkt[ihl + 5], pkt[ihl + 6], pkt[ihl + 7]]);
        if refuses_new_tcp || self.nat4.active_count >= self.nat4.max_active {
            return match build_syn_rst_v4(dst_ip, dst_port, src_ip, src_port, seq) {
                Some(rst) => PacketAction::RefusedSyn(rst),
                None => PacketAction::Drop,
            };
        }
        let Some(nat_port) = self.nat4.allocate_port() else {
            return match build_syn_rst_v4(dst_ip, dst_port, src_ip, src_port, seq) {
                Some(rst) => PacketAction::RefusedSyn(rst),
                None => PacketAction::Drop,
            };
        };

        let generation = self.nat4.alloc_generation();
        self.nat4.by_flow.insert(tuple, nat_port);
        self.nat4.by_port.insert(
            nat_port,
            NatEntry {
                generation,
                flow: tuple,
                state: NatState::Syn {
                    first_seen: now,
                    last_seen: now,
                    retries: 0,
                    fin_client: false,
                },
                task: None,
            },
        );
        self.nat4.active_count += 1;

        rewrite_v4_tcp(
            pkt,
            ihl,
            self.addrs.peer_v4,
            nat_port,
            self.addrs.local_v4,
            self.port_v4,
        );
        PacketAction::NewSynRewritten {
            ipv6: false,
            nat_port,
            generation,
        }
    }

    fn process_v6(
        &mut self,
        pkt: &mut Vec<u8>,
        refuses_new_tcp: bool,
        now: Instant,
    ) -> PacketAction {
        if pkt.len() < 40 {
            return PacketAction::Drop;
        }
        let payload_len = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
        let total_len = 40 + payload_len;
        if total_len > pkt.len() {
            return PacketAction::Drop;
        }
        let Some((next_header, l4_offset)) = parse_ipv6_l4(pkt, total_len) else {
            return PacketAction::Drop;
        };
        if next_header == 58 {
            return self.translate_icmp_error_v6(pkt, l4_offset, total_len);
        }
        if next_header != 6 || self.listener_v6.is_none() {
            return PacketAction::PassThrough;
        }
        if total_len < pkt.len() {
            pkt.truncate(total_len);
        }
        if total_len < l4_offset + 20 {
            return PacketAction::Drop;
        }
        let data_offset = ((pkt[l4_offset + 12] >> 4) as usize) * 4;
        if data_offset < 20 || l4_offset + data_offset > total_len {
            return PacketAction::Drop;
        }

        let mut src_bytes = [0u8; 16];
        let mut dst_bytes = [0u8; 16];
        src_bytes.copy_from_slice(&pkt[8..24]);
        dst_bytes.copy_from_slice(&pkt[24..40]);
        let src_ip = Ipv6Addr::from(src_bytes);
        let dst_ip = Ipv6Addr::from(dst_bytes);
        let src_port = u16::from_be_bytes([pkt[l4_offset], pkt[l4_offset + 1]]);
        let dst_port = u16::from_be_bytes([pkt[l4_offset + 2], pkt[l4_offset + 3]]);
        if src_port == 0 || dst_port == 0 {
            return PacketAction::Drop;
        }
        let flags = pkt[l4_offset + 13];
        let is_fin = (flags & TCP_FIN) != 0;
        let is_rst = (flags & TCP_RST) != 0;
        let is_syn_only = (flags & (TCP_SYN | TCP_ACK | TCP_RST | TCP_FIN)) == TCP_SYN;

        // 1. Return packet from local IPv6 listener back to client.
        if src_ip == self.addrs.local_v6 && src_port == self.port_v6 && dst_ip == self.addrs.peer_v6
        {
            let Some(entry) = self.nat6.by_port.get(&dst_port) else {
                if is_rst {
                    return PacketAction::Drop;
                }
                let seq = u32::from_be_bytes([
                    pkt[l4_offset + 4],
                    pkt[l4_offset + 5],
                    pkt[l4_offset + 6],
                    pkt[l4_offset + 7],
                ]);
                let ack = u32::from_be_bytes([
                    pkt[l4_offset + 8],
                    pkt[l4_offset + 9],
                    pkt[l4_offset + 10],
                    pkt[l4_offset + 11],
                ]);
                let tcp_payload_len = total_len - l4_offset - data_offset;
                return match build_rst_v6(
                    dst_ip,
                    dst_port,
                    src_ip,
                    src_port,
                    flags,
                    seq,
                    ack,
                    tcp_payload_len,
                ) {
                    Some(rst) => PacketAction::SendControl(rst),
                    None => PacketAction::Drop,
                };
            };
            let flow = entry.flow;
            if flags & (TCP_SYN | TCP_ACK | TCP_RST) == TCP_SYN | TCP_ACK {
                self.nat6.path = ReturnPath::Native;
            }
            if is_rst {
                self.nat6.mark_closing(dst_port, now, true);
            } else {
                let mut both_fin = false;
                if let Some(entry) = self.nat6.by_port.get_mut(&dst_port) {
                    match &mut entry.state {
                        NatState::Syn { last_seen, .. } => {
                            *last_seen = now;
                        }
                        NatState::Active {
                            last_seen,
                            fin_client,
                            fin_kernel,
                        } => {
                            *last_seen = now;
                            if is_fin {
                                *fin_kernel = true;
                            }
                            both_fin = *fin_client && *fin_kernel;
                        }
                        NatState::Closing { .. } => {}
                    }
                }
                if both_fin {
                    self.nat6.mark_fin_closing(dst_port, now);
                }
            }
            rewrite_v6_tcp(
                pkt,
                l4_offset,
                flow.target_ip,
                flow.target_port,
                flow.client_ip,
                flow.client_port,
            );
            return PacketAction::ForwardRewritten;
        }

        // 2. Outbound packet from TUN client.
        if (dst_ip == self.addrs.local_v6 && dst_port == self.port_v6)
            || src_ip.is_multicast()
            || src_ip.is_unspecified()
            || dst_ip.is_multicast()
            || dst_ip.is_unspecified()
        {
            return PacketAction::Drop;
        }

        let tuple = FlowTuple {
            client_ip: src_ip,
            client_port: src_port,
            target_ip: dst_ip,
            target_port: dst_port,
        };

        if self.nat6.use_userspace(&tuple, is_syn_only, now, "IPv6") {
            self.listener_v6 = None;
            self.port_v6 = 0;
            return PacketAction::PassThrough;
        }
        if let Some(&nat_port) = self.nat6.by_flow.get(&tuple) {
            let is_closing = self
                .nat6
                .by_port
                .get(&nat_port)
                .is_some_and(|e| matches!(e.state, NatState::Closing { .. }));
            if is_syn_only && is_closing {
                self.nat6.by_flow.remove(&tuple);
            } else {
                if is_rst {
                    let in_syn_or_active = self.nat6.by_port.get(&nat_port).is_some_and(|e| {
                        matches!(e.state, NatState::Syn { .. } | NatState::Active { .. })
                    });
                    if in_syn_or_active {
                        if !verify_v6_tcp_checksum(&pkt[..total_len], l4_offset, src_ip, dst_ip) {
                            return PacketAction::Drop;
                        }
                        self.nat6.mark_closing(nat_port, now, true);
                    }
                } else {
                    let mut both_fin = false;
                    let refresh_syn = self.nat6.path == ReturnPath::Native;
                    if let Some(entry) = self.nat6.by_port.get_mut(&nat_port) {
                        match &mut entry.state {
                            NatState::Active {
                                last_seen,
                                fin_client,
                                fin_kernel,
                            } => {
                                *last_seen = now;
                                if is_fin {
                                    *fin_client = true;
                                }
                                both_fin = *fin_client && *fin_kernel;
                            }
                            NatState::Syn {
                                last_seen,
                                retries,
                                fin_client,
                                ..
                            } => {
                                if refresh_syn {
                                    *last_seen = now;
                                } else if is_syn_only {
                                    *retries = retries.saturating_add(1);
                                }
                                if is_fin {
                                    *fin_client = true;
                                }
                            }
                            NatState::Closing { .. } => {}
                        }
                    }
                    if both_fin {
                        self.nat6.mark_fin_closing(nat_port, now);
                    }
                }
                rewrite_v6_tcp(
                    pkt,
                    l4_offset,
                    self.addrs.peer_v6,
                    nat_port,
                    self.addrs.local_v6,
                    self.port_v6,
                );
                return PacketAction::ForwardRewritten;
            }
        }

        if !is_syn_only {
            if is_rst {
                return PacketAction::Drop;
            }
            if !verify_v6_tcp_checksum(&pkt[..total_len], l4_offset, src_ip, dst_ip) {
                return PacketAction::Drop;
            }
            let seq = u32::from_be_bytes([
                pkt[l4_offset + 4],
                pkt[l4_offset + 5],
                pkt[l4_offset + 6],
                pkt[l4_offset + 7],
            ]);
            let ack = u32::from_be_bytes([
                pkt[l4_offset + 8],
                pkt[l4_offset + 9],
                pkt[l4_offset + 10],
                pkt[l4_offset + 11],
            ]);
            let tcp_payload_len = total_len - l4_offset - data_offset;
            return match build_rst_v6(
                dst_ip,
                dst_port,
                src_ip,
                src_port,
                flags,
                seq,
                ack,
                tcp_payload_len,
            ) {
                Some(rst) => PacketAction::SendControl(rst),
                None => PacketAction::Drop,
            };
        }

        if !verify_v6_tcp_checksum(&pkt[..total_len], l4_offset, src_ip, dst_ip) {
            return PacketAction::Drop;
        }

        let seq = u32::from_be_bytes([
            pkt[l4_offset + 4],
            pkt[l4_offset + 5],
            pkt[l4_offset + 6],
            pkt[l4_offset + 7],
        ]);
        if refuses_new_tcp || self.nat6.active_count >= self.nat6.max_active {
            return match build_syn_rst_v6(dst_ip, dst_port, src_ip, src_port, seq) {
                Some(rst) => PacketAction::RefusedSyn(rst),
                None => PacketAction::Drop,
            };
        }
        let Some(nat_port) = self.nat6.allocate_port() else {
            return match build_syn_rst_v6(dst_ip, dst_port, src_ip, src_port, seq) {
                Some(rst) => PacketAction::RefusedSyn(rst),
                None => PacketAction::Drop,
            };
        };

        let generation = self.nat6.alloc_generation();
        self.nat6.by_flow.insert(tuple, nat_port);
        self.nat6.by_port.insert(
            nat_port,
            NatEntry {
                generation,
                flow: tuple,
                state: NatState::Syn {
                    first_seen: now,
                    last_seen: now,
                    retries: 0,
                    fin_client: false,
                },
                task: None,
            },
        );
        self.nat6.active_count += 1;

        rewrite_v6_tcp(
            pkt,
            l4_offset,
            self.addrs.peer_v6,
            nat_port,
            self.addrs.local_v6,
            self.port_v6,
        );
        PacketAction::NewSynRewritten {
            ipv6: true,
            nat_port,
            generation,
        }
    }

    fn translate_icmp_error_v4(
        &self,
        pkt: &mut Vec<u8>,
        outer_ihl: usize,
        total_len: usize,
    ) -> PacketAction {
        if self.listener_v4.is_none() {
            return PacketAction::PassThrough;
        }
        if (u16::from_be_bytes([pkt[6], pkt[7]]) & 0x3fff) != 0 {
            return PacketAction::PassThrough;
        }
        // Need outer IPv4 + 8B ICMP header + 20B quoted IPv4 + 8B quoted TCP ports.
        if total_len < outer_ihl + 8 + 20 + 8 {
            return PacketAction::PassThrough;
        }
        // ICMPv4 error types: 3 (Dest Unreachable / Frag Needed), 11 (Time Exceeded), 12 (Param Problem).
        if !matches!(pkt[outer_ihl], 3 | 11 | 12) {
            return PacketAction::PassThrough;
        }
        let Ok(outer_ip) = Ipv4Packet::new_checked(&pkt[..total_len]) else {
            return PacketAction::Drop;
        };
        if !outer_ip.verify_checksum() || checksum(&pkt[outer_ihl..total_len], 0) != 0 {
            return PacketAction::Drop;
        }

        let q_off = outer_ihl + 8;
        if (pkt[q_off] >> 4) != 4 {
            return PacketAction::PassThrough;
        }
        let q_ihl = ((pkt[q_off] & 0x0f) as usize) * 4;
        if q_ihl < 20 || q_off + q_ihl + 8 > total_len || pkt[q_off + 9] != 6 {
            return PacketAction::PassThrough;
        }

        let outer_src = Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]);
        let outer_dst = Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]);
        let q_tcp_off = q_off + q_ihl;
        let q_src_ip = Ipv4Addr::new(
            pkt[q_off + 12],
            pkt[q_off + 13],
            pkt[q_off + 14],
            pkt[q_off + 15],
        );
        let q_dst_ip = Ipv4Addr::new(
            pkt[q_off + 16],
            pkt[q_off + 17],
            pkt[q_off + 18],
            pkt[q_off + 19],
        );
        let q_src_port = u16::from_be_bytes([pkt[q_tcp_off], pkt[q_tcp_off + 1]]);
        let q_dst_port = u16::from_be_bytes([pkt[q_tcp_off + 2], pkt[q_tcp_off + 3]]);

        let (
            new_outer_src,
            new_outer_dst,
            new_q_src_ip,
            new_q_src_port,
            new_q_dst_ip,
            new_q_dst_port,
        ) = if outer_src == self.addrs.local_v4 && outer_dst == self.addrs.peer_v4 {
            // Direction A: Kernel -> Client
            if q_src_ip == self.addrs.peer_v4
                && q_dst_ip == self.addrs.local_v4
                && q_dst_port == self.port_v4
                && let Some(entry) = self.nat4.by_port.get(&q_src_port)
            {
                let f = entry.flow;
                (
                    f.target_ip,
                    f.client_ip,
                    f.client_ip,
                    f.client_port,
                    f.target_ip,
                    f.target_port,
                )
            } else if q_src_ip == self.addrs.local_v4
                && q_src_port == self.port_v4
                && q_dst_ip == self.addrs.peer_v4
                && let Some(entry) = self.nat4.by_port.get(&q_dst_port)
            {
                let f = entry.flow;
                (
                    f.target_ip,
                    f.client_ip,
                    f.target_ip,
                    f.target_port,
                    f.client_ip,
                    f.client_port,
                )
            } else {
                return PacketAction::PassThrough;
            }
        } else {
            // Direction B: Client / Downstream router -> Kernel (e.g. PMTUD for target->client)
            let tuple = FlowTuple {
                client_ip: q_dst_ip,
                client_port: q_dst_port,
                target_ip: q_src_ip,
                target_port: q_src_port,
            };
            let Some(&nat_port) = self.nat4.by_flow.get(&tuple) else {
                return PacketAction::PassThrough;
            };
            (
                self.addrs.peer_v4,
                self.addrs.local_v4,
                self.addrs.local_v4,
                self.port_v4,
                self.addrs.peer_v4,
                nat_port,
            )
        };

        pkt.truncate(total_len);
        // Update quoted TCP checksum if the 16..18 checksum field is inside the quoted payload.
        if q_tcp_off + 18 <= total_len {
            let old_q_tcp_sum = u16::from_be_bytes([pkt[q_tcp_off + 16], pkt[q_tcp_off + 17]]);
            let mut tcp_sum = ChecksumUpdater::new(old_q_tcp_sum);
            tcp_sum.sub_bytes(&pkt[q_off + 12..q_off + 20]);
            tcp_sum.sub_u16(q_src_port);
            tcp_sum.sub_u16(q_dst_port);
            tcp_sum.add_bytes(&new_q_src_ip.octets());
            tcp_sum.add_bytes(&new_q_dst_ip.octets());
            tcp_sum.add_u16(new_q_src_port);
            tcp_sum.add_u16(new_q_dst_port);
            pkt[q_tcp_off + 16..q_tcp_off + 18].copy_from_slice(&tcp_sum.finish().to_be_bytes());
        }

        // Rewrite quoted inner IPv4 + TCP ports + recompute quoted IPv4 checksum.
        pkt[q_off + 12..q_off + 16].copy_from_slice(&new_q_src_ip.octets());
        pkt[q_off + 16..q_off + 20].copy_from_slice(&new_q_dst_ip.octets());
        pkt[q_tcp_off..q_tcp_off + 2].copy_from_slice(&new_q_src_port.to_be_bytes());
        pkt[q_tcp_off + 2..q_tcp_off + 4].copy_from_slice(&new_q_dst_port.to_be_bytes());
        pkt[q_off + 10..q_off + 12].copy_from_slice(&[0, 0]);
        let q_ip_sum = checksum(&pkt[q_off..q_off + q_ihl], 0);
        pkt[q_off + 10..q_off + 12].copy_from_slice(&q_ip_sum.to_be_bytes());

        // Rewrite outer IPv4 src/dst + recompute outer IPv4 checksum and outer ICMP checksum.
        pkt[12..16].copy_from_slice(&new_outer_src.octets());
        pkt[16..20].copy_from_slice(&new_outer_dst.octets());
        pkt[10..12].copy_from_slice(&[0, 0]);
        let outer_ip_sum = checksum(&pkt[..outer_ihl], 0);
        pkt[10..12].copy_from_slice(&outer_ip_sum.to_be_bytes());

        pkt[outer_ihl + 2..outer_ihl + 4].copy_from_slice(&[0, 0]);
        let outer_icmp_sum = checksum(&pkt[outer_ihl..total_len], 0);
        pkt[outer_ihl + 2..outer_ihl + 4].copy_from_slice(&outer_icmp_sum.to_be_bytes());
        PacketAction::ForwardRewritten
    }

    fn translate_icmp_error_v6(
        &self,
        pkt: &mut Vec<u8>,
        l4_offset: usize,
        total_len: usize,
    ) -> PacketAction {
        if self.listener_v6.is_none() {
            return PacketAction::PassThrough;
        }
        // Need outer ICMPv6 (8B) + quoted IPv6 (40B) + quoted TCP ports (8B).
        if total_len < l4_offset + 8 + 40 + 8 {
            return PacketAction::PassThrough;
        }
        // ICMPv6 error types: 1 (Dest Unreachable), 2 (Packet Too Big), 3 (Time Exceeded), 4 (Param Problem).
        if !matches!(pkt[l4_offset], 1..=4) {
            return PacketAction::PassThrough;
        }
        if Ipv6Packet::new_checked(&pkt[..total_len]).is_err() {
            return PacketAction::Drop;
        }
        let mut outer_src_bytes = [0u8; 16];
        let mut outer_dst_bytes = [0u8; 16];
        outer_src_bytes.copy_from_slice(&pkt[8..24]);
        outer_dst_bytes.copy_from_slice(&pkt[24..40]);
        let outer_src = Ipv6Addr::from(outer_src_bytes);
        let outer_dst = Ipv6Addr::from(outer_dst_bytes);

        let icmp_len = total_len - l4_offset;
        let outer_pseudo = partial_sum(&outer_src_bytes)
            + partial_sum(&outer_dst_bytes)
            + (icmp_len as u32)
            + 58u32;
        if checksum(&pkt[l4_offset..total_len], outer_pseudo) != 0 {
            return PacketAction::Drop;
        }

        let q_off = l4_offset + 8;
        if (pkt[q_off] >> 4) != 6 {
            return PacketAction::PassThrough;
        }
        let Some((q_next, q_rel_l4)) = parse_ipv6_l4(&pkt[q_off..total_len], total_len - q_off)
        else {
            return PacketAction::PassThrough;
        };
        let q_tcp_off = q_off + q_rel_l4;
        if q_next != 6 || q_tcp_off + 8 > total_len {
            return PacketAction::PassThrough;
        }

        let mut q_src_bytes = [0u8; 16];
        let mut q_dst_bytes = [0u8; 16];
        q_src_bytes.copy_from_slice(&pkt[q_off + 8..q_off + 24]);
        q_dst_bytes.copy_from_slice(&pkt[q_off + 24..q_off + 40]);
        let q_src_ip = Ipv6Addr::from(q_src_bytes);
        let q_dst_ip = Ipv6Addr::from(q_dst_bytes);
        let q_src_port = u16::from_be_bytes([pkt[q_tcp_off], pkt[q_tcp_off + 1]]);
        let q_dst_port = u16::from_be_bytes([pkt[q_tcp_off + 2], pkt[q_tcp_off + 3]]);

        let (
            new_outer_src,
            new_outer_dst,
            new_q_src_ip,
            new_q_src_port,
            new_q_dst_ip,
            new_q_dst_port,
        ) = if outer_src == self.addrs.local_v6 && outer_dst == self.addrs.peer_v6 {
            // Direction A: Kernel -> Client
            if q_src_ip == self.addrs.peer_v6
                && q_dst_ip == self.addrs.local_v6
                && q_dst_port == self.port_v6
                && let Some(entry) = self.nat6.by_port.get(&q_src_port)
            {
                let f = entry.flow;
                (
                    f.target_ip,
                    f.client_ip,
                    f.client_ip,
                    f.client_port,
                    f.target_ip,
                    f.target_port,
                )
            } else if q_src_ip == self.addrs.local_v6
                && q_src_port == self.port_v6
                && q_dst_ip == self.addrs.peer_v6
                && let Some(entry) = self.nat6.by_port.get(&q_dst_port)
            {
                let f = entry.flow;
                (
                    f.target_ip,
                    f.client_ip,
                    f.target_ip,
                    f.target_port,
                    f.client_ip,
                    f.client_port,
                )
            } else {
                return PacketAction::PassThrough;
            }
        } else {
            // Direction B: Client / Downstream router -> Kernel
            let tuple = FlowTuple {
                client_ip: q_dst_ip,
                client_port: q_dst_port,
                target_ip: q_src_ip,
                target_port: q_src_port,
            };
            let Some(&nat_port) = self.nat6.by_flow.get(&tuple) else {
                return PacketAction::PassThrough;
            };
            (
                self.addrs.peer_v6,
                self.addrs.local_v6,
                self.addrs.local_v6,
                self.port_v6,
                self.addrs.peer_v6,
                nat_port,
            )
        };

        pkt.truncate(total_len);
        if q_tcp_off + 18 <= total_len {
            let old_q_tcp_sum = u16::from_be_bytes([pkt[q_tcp_off + 16], pkt[q_tcp_off + 17]]);
            let mut tcp_sum = ChecksumUpdater::new(old_q_tcp_sum);
            tcp_sum.sub_bytes(&pkt[q_off + 8..q_off + 40]);
            tcp_sum.sub_u16(q_src_port);
            tcp_sum.sub_u16(q_dst_port);
            tcp_sum.add_bytes(&new_q_src_ip.octets());
            tcp_sum.add_bytes(&new_q_dst_ip.octets());
            tcp_sum.add_u16(new_q_src_port);
            tcp_sum.add_u16(new_q_dst_port);
            pkt[q_tcp_off + 16..q_tcp_off + 18].copy_from_slice(&tcp_sum.finish().to_be_bytes());
        }

        pkt[q_off + 8..q_off + 24].copy_from_slice(&new_q_src_ip.octets());
        pkt[q_off + 24..q_off + 40].copy_from_slice(&new_q_dst_ip.octets());
        pkt[q_tcp_off..q_tcp_off + 2].copy_from_slice(&new_q_src_port.to_be_bytes());
        pkt[q_tcp_off + 2..q_tcp_off + 4].copy_from_slice(&new_q_dst_port.to_be_bytes());

        pkt[8..24].copy_from_slice(&new_outer_src.octets());
        pkt[24..40].copy_from_slice(&new_outer_dst.octets());
        pkt[l4_offset + 2..l4_offset + 4].copy_from_slice(&[0, 0]);
        let new_pseudo = partial_sum(&new_outer_src.octets())
            + partial_sum(&new_outer_dst.octets())
            + (icmp_len as u32)
            + 58u32;
        let outer_icmp_sum = checksum(&pkt[l4_offset..total_len], new_pseudo);
        pkt[l4_offset + 2..l4_offset + 4].copy_from_slice(&outer_icmp_sum.to_be_bytes());
        PacketAction::ForwardRewritten
    }
}

pub(crate) fn parse_ipv6_l4(pkt: &[u8], total_len: usize) -> Option<(u8, usize)> {
    if total_len < 40 || total_len > pkt.len() {
        return None;
    }
    let mut next_header = pkt[6];
    let mut l4_offset = 40usize;
    for _ in 0..8 {
        if !matches!(next_header, 0 | 43 | 60) {
            break;
        }
        let ext = Ipv6ExtHeader::new_checked(&pkt[l4_offset..total_len]).ok()?;
        next_header = ext.next_header().into();
        let step = (ext.header_len() as usize + 1) * 8;
        if l4_offset + step > total_len {
            return None;
        }
        l4_offset += step;
    }
    Some((next_header, l4_offset))
}

#[inline]
fn verify_v4_tcp_checksum(pkt: &[u8], ihl: usize, src_ip: Ipv4Addr, dst_ip: Ipv4Addr) -> bool {
    let Ok(ip_pkt) = Ipv4Packet::new_checked(pkt) else {
        return false;
    };
    if !ip_pkt.verify_checksum() {
        return false;
    }
    let Ok(tcp_pkt) = TcpPacket::new_checked(&pkt[ihl..]) else {
        return false;
    };
    tcp_pkt.verify_checksum(&IpAddress::Ipv4(src_ip), &IpAddress::Ipv4(dst_ip))
}

#[inline]
fn verify_v6_tcp_checksum(
    pkt: &[u8],
    l4_offset: usize,
    src_ip: Ipv6Addr,
    dst_ip: Ipv6Addr,
) -> bool {
    if Ipv6Packet::new_checked(pkt).is_err() {
        return false;
    }
    let Ok(tcp_pkt) = TcpPacket::new_checked(&pkt[l4_offset..]) else {
        return false;
    };
    tcp_pkt.verify_checksum(&IpAddress::Ipv6(src_ip), &IpAddress::Ipv6(dst_ip))
}

async fn bind_tcp_listener(
    addr: SocketAddr,
    ipv6: bool,
    tun_index: Option<u32>,
    tun_name: Option<&str>,
) -> Result<TcpListener> {
    let mut attempts = 0usize;
    loop {
        let domain = if ipv6 { Domain::IPV6 } else { Domain::IPV4 };
        let socket = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
        socket.set_nonblocking(true)?;
        if ipv6 {
            socket.set_only_v6(true)?;
        }
        clyntis_platform::bind_socket_to_interface(&socket, ipv6, tun_index, tun_name)?;
        match socket.bind(&addr.into()) {
            Ok(()) => {
                socket.listen(1024)?;
                let std_listener: std::net::TcpListener = socket.into();
                return Ok(TcpListener::from_std(std_listener)?);
            }
            Err(err)
                if (ipv6 || cfg!(windows))
                    && err.kind() == std::io::ErrorKind::AddrNotAvailable
                    && attempts < 6 =>
            {
                attempts += 1;
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            Err(err) => return Err(err.into()),
        }
    }
}

#[inline]
fn rewrite_v4_tcp(
    pkt: &mut [u8],
    ihl: usize,
    new_src_ip: Ipv4Addr,
    new_src_port: u16,
    new_dst_ip: Ipv4Addr,
    new_dst_port: u16,
) {
    let old_ip_sum = u16::from_be_bytes([pkt[10], pkt[11]]);
    let old_tcp_sum = u16::from_be_bytes([pkt[ihl + 16], pkt[ihl + 17]]);
    let old_src_port = u16::from_be_bytes([pkt[ihl], pkt[ihl + 1]]);
    let old_dst_port = u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]]);

    let mut ip_sum = ChecksumUpdater::new(old_ip_sum);
    ip_sum.sub_bytes(&pkt[12..20]);

    let mut tcp_sum = ChecksumUpdater::new(old_tcp_sum);
    tcp_sum.sub_bytes(&pkt[12..20]);
    tcp_sum.sub_u16(old_src_port);
    tcp_sum.sub_u16(old_dst_port);

    let new_src = new_src_ip.octets();
    let new_dst = new_dst_ip.octets();
    pkt[12..16].copy_from_slice(&new_src);
    pkt[16..20].copy_from_slice(&new_dst);
    pkt[ihl..ihl + 2].copy_from_slice(&new_src_port.to_be_bytes());
    pkt[ihl + 2..ihl + 4].copy_from_slice(&new_dst_port.to_be_bytes());

    ip_sum.add_bytes(&pkt[12..20]);
    tcp_sum.add_bytes(&pkt[12..20]);
    tcp_sum.add_u16(new_src_port);
    tcp_sum.add_u16(new_dst_port);

    pkt[10..12].copy_from_slice(&ip_sum.finish().to_be_bytes());
    pkt[ihl + 16..ihl + 18].copy_from_slice(&tcp_sum.finish().to_be_bytes());
}

#[inline]
fn rewrite_v6_tcp(
    pkt: &mut [u8],
    l4_offset: usize,
    new_src_ip: Ipv6Addr,
    new_src_port: u16,
    new_dst_ip: Ipv6Addr,
    new_dst_port: u16,
) {
    let old_tcp_sum = u16::from_be_bytes([pkt[l4_offset + 16], pkt[l4_offset + 17]]);
    let old_src_port = u16::from_be_bytes([pkt[l4_offset], pkt[l4_offset + 1]]);
    let old_dst_port = u16::from_be_bytes([pkt[l4_offset + 2], pkt[l4_offset + 3]]);

    let mut tcp_sum = ChecksumUpdater::new(old_tcp_sum);
    tcp_sum.sub_bytes(&pkt[8..40]);
    tcp_sum.sub_u16(old_src_port);
    tcp_sum.sub_u16(old_dst_port);

    pkt[8..24].copy_from_slice(&new_src_ip.octets());
    pkt[24..40].copy_from_slice(&new_dst_ip.octets());
    pkt[l4_offset..l4_offset + 2].copy_from_slice(&new_src_port.to_be_bytes());
    pkt[l4_offset + 2..l4_offset + 4].copy_from_slice(&new_dst_port.to_be_bytes());

    tcp_sum.add_bytes(&pkt[8..40]);
    tcp_sum.add_u16(new_src_port);
    tcp_sum.add_u16(new_dst_port);

    pkt[l4_offset + 16..l4_offset + 18].copy_from_slice(&tcp_sum.finish().to_be_bytes());
}

fn build_syn_rst_v4(
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    incoming_seq: u32,
) -> Option<Vec<u8>> {
    build_tcp_v4(
        src_ip,
        src_port,
        dst_ip,
        dst_port,
        0,
        incoming_seq.wrapping_add(1),
        TCP_RST | TCP_ACK,
    )
}

#[allow(clippy::too_many_arguments)]
fn build_rst_v4(
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    incoming_flags: u8,
    incoming_seq: u32,
    incoming_ack: u32,
    incoming_payload_len: usize,
) -> Option<Vec<u8>> {
    if (incoming_flags & TCP_ACK) != 0 {
        build_tcp_v4(src_ip, src_port, dst_ip, dst_port, incoming_ack, 0, TCP_RST)
    } else {
        let mut seg_len = incoming_payload_len as u32;
        if (incoming_flags & TCP_SYN) != 0 {
            seg_len = seg_len.wrapping_add(1);
        }
        if (incoming_flags & TCP_FIN) != 0 {
            seg_len = seg_len.wrapping_add(1);
        }
        build_tcp_v4(
            src_ip,
            src_port,
            dst_ip,
            dst_port,
            0,
            incoming_seq.wrapping_add(seg_len),
            TCP_RST | TCP_ACK,
        )
    }
}

fn build_tcp_v4(
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    seq: u32,
    ack: u32,
    flags: u8,
) -> Option<Vec<u8>> {
    let mut buf = TX_POOL.take(40);
    write_ipv4_header(&mut buf[..20], src_ip.octets(), dst_ip.octets(), 6, 20);
    write_tcp_header(&mut buf[20..40], src_port, dst_port, seq, ack, flags);
    let pseudo = partial_sum(&src_ip.octets()) + partial_sum(&dst_ip.octets()) + 6u32 + 20u32;
    let sum = checksum(&buf[20..40], pseudo);
    buf[36..38].copy_from_slice(&sum.to_be_bytes());
    Some(buf)
}

fn build_syn_rst_v6(
    src_ip: Ipv6Addr,
    src_port: u16,
    dst_ip: Ipv6Addr,
    dst_port: u16,
    incoming_seq: u32,
) -> Option<Vec<u8>> {
    build_tcp_v6(
        src_ip,
        src_port,
        dst_ip,
        dst_port,
        0,
        incoming_seq.wrapping_add(1),
        TCP_RST | TCP_ACK,
    )
}

#[allow(clippy::too_many_arguments)]
fn build_rst_v6(
    src_ip: Ipv6Addr,
    src_port: u16,
    dst_ip: Ipv6Addr,
    dst_port: u16,
    incoming_flags: u8,
    incoming_seq: u32,
    incoming_ack: u32,
    incoming_payload_len: usize,
) -> Option<Vec<u8>> {
    if (incoming_flags & TCP_ACK) != 0 {
        build_tcp_v6(src_ip, src_port, dst_ip, dst_port, incoming_ack, 0, TCP_RST)
    } else {
        let mut seg_len = incoming_payload_len as u32;
        if (incoming_flags & TCP_SYN) != 0 {
            seg_len = seg_len.wrapping_add(1);
        }
        if (incoming_flags & TCP_FIN) != 0 {
            seg_len = seg_len.wrapping_add(1);
        }
        build_tcp_v6(
            src_ip,
            src_port,
            dst_ip,
            dst_port,
            0,
            incoming_seq.wrapping_add(seg_len),
            TCP_RST | TCP_ACK,
        )
    }
}

fn build_tcp_v6(
    src_ip: Ipv6Addr,
    src_port: u16,
    dst_ip: Ipv6Addr,
    dst_port: u16,
    seq: u32,
    ack: u32,
    flags: u8,
) -> Option<Vec<u8>> {
    let mut buf = TX_POOL.take(60);
    write_ipv6_header(&mut buf[..40], src_ip.octets(), dst_ip.octets(), 6, 20);
    write_tcp_header(&mut buf[40..60], src_port, dst_port, seq, ack, flags);
    let pseudo = partial_sum(&src_ip.octets()) + partial_sum(&dst_ip.octets()) + 20u32 + 6u32;
    let sum = checksum(&buf[40..60], pseudo);
    buf[56..58].copy_from_slice(&sum.to_be_bytes());
    Some(buf)
}

#[inline]
fn write_tcp_header(hdr: &mut [u8], src_port: u16, dst_port: u16, seq: u32, ack: u32, flags: u8) {
    hdr.fill(0);
    hdr[0..2].copy_from_slice(&src_port.to_be_bytes());
    hdr[2..4].copy_from_slice(&dst_port.to_be_bytes());
    hdr[4..8].copy_from_slice(&seq.to_be_bytes());
    hdr[8..12].copy_from_slice(&ack.to_be_bytes());
    hdr[12] = 5 << 4; // 20-byte header
    hdr[13] = flags;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn loopback_listener_addrs() -> SystemTunAddrs {
        SystemTunAddrs {
            local_v4: Ipv4Addr::LOCALHOST,
            peer_v4: Ipv4Addr::new(198, 18, 0, 2),
            local_v6: Ipv6Addr::LOCALHOST,
            peer_v6: "fdfe:dcba:9876::2".parse().unwrap(),
            tun_index: None,
            tun_name: None,
            bind_unspecified: false,
            verify_return_path: false,
            loopback_test: false,
        }
    }

    fn ios_addrs() -> SystemTunAddrs {
        SystemTunAddrs {
            local_v4: Ipv4Addr::new(198, 18, 0, 2),
            peer_v4: Ipv4Addr::new(198, 18, 0, 1),
            local_v6: "fdfe:dcba:9876::2".parse().unwrap(),
            peer_v6: "fdfe:dcba:9876::1".parse().unwrap(),
            tun_index: None,
            tun_name: None,
            bind_unspecified: true,
            verify_return_path: true,
            loopback_test: false,
        }
    }

    #[tokio::test]
    async fn hosted_listener_without_a_return_path_releases_pending_flows_on_retry() {
        let addrs = ios_addrs();
        let mut sys = SystemTcp::bind(addrs.clone(), true, Budget::HOSTED)
            .await
            .unwrap();
        let now = Instant::now();
        let syn = make_v4_tcp(
            addrs.local_v4,
            51000,
            Ipv4Addr::new(203, 0, 113, 1),
            443,
            100,
            0,
            TCP_SYN,
            &[],
            &[],
        );
        let mut first = syn.clone();
        assert!(matches!(
            sys.process_packet(&mut first, false, now),
            PacketAction::NewSynRewritten { .. }
        ));
        // 1st retry at +1s stays on native path (tolerates single transient jitter).
        let mut retry1 = syn.clone();
        assert!(matches!(
            sys.process_packet(&mut retry1, false, now + Duration::from_secs(1)),
            PacketAction::ForwardRewritten
        ));
        assert_eq!(sys.telemetry_mode(), 4);
        // 2nd retry past HOST_HANDSHAKE_GRACE (2s) triggers fallback to userspace TCP.
        let mut retry2 = syn.clone();
        let later = now + Duration::from_secs(3);
        assert!(matches!(
            sys.process_packet(&mut retry2, false, later),
            PacketAction::PassThrough
        ));
        assert!(sys.listener_v4().is_none());
        assert!(!sys.is_exhausted());
        assert_eq!(sys.telemetry_mode(), 6);
        assert_eq!(retry2, syn);
        assert_eq!(sys.active_count(), 0);
        let mut v6 = make_v6_tcp(
            addrs.local_v6,
            51000,
            "2001:db8::1".parse().unwrap(),
            443,
            100,
            0,
            TCP_SYN,
            &[],
            false,
        );
        let mut first6 = v6.clone();
        assert!(matches!(
            sys.process_packet(&mut first6, false, later),
            PacketAction::NewSynRewritten { .. }
        ));
        let mut v6_retry1 = v6.clone();
        assert!(matches!(
            sys.process_packet(&mut v6_retry1, false, later + Duration::from_secs(1)),
            PacketAction::ForwardRewritten
        ));
        assert!(matches!(
            sys.process_packet(&mut v6, false, later + Duration::from_secs(3)),
            PacketAction::PassThrough
        ));
        assert!(sys.listener_v6().is_none());
        assert!(sys.is_exhausted());
        assert_eq!(sys.telemetry_mode(), 6);
    }

    #[allow(clippy::too_many_arguments)]
    fn make_v4_tcp(
        src_ip: Ipv4Addr,
        src_port: u16,
        dst_ip: Ipv4Addr,
        dst_port: u16,
        seq: u32,
        ack: u32,
        flags: u8,
        payload: &[u8],
        options: &[u8],
    ) -> Vec<u8> {
        assert_eq!(options.len() % 4, 0);
        let ihl = 20 + options.len();
        let tcp_len = 20 + payload.len();
        let mut pkt = vec![0u8; ihl + tcp_len];
        pkt[0] = 0x40 | ((ihl / 4) as u8);
        pkt[2..4].copy_from_slice(&((ihl + tcp_len) as u16).to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 6;
        pkt[12..16].copy_from_slice(&src_ip.octets());
        pkt[16..20].copy_from_slice(&dst_ip.octets());
        pkt[20..ihl].copy_from_slice(options);
        let ip_sum = checksum(&pkt[..ihl], 0);
        pkt[10..12].copy_from_slice(&ip_sum.to_be_bytes());

        write_tcp_header(&mut pkt[ihl..ihl + 20], src_port, dst_port, seq, ack, flags);
        pkt[ihl + 14..ihl + 16].copy_from_slice(&65535u16.to_be_bytes());
        pkt[ihl + 20..].copy_from_slice(payload);
        let pseudo =
            partial_sum(&src_ip.octets()) + partial_sum(&dst_ip.octets()) + 6u32 + (tcp_len as u32);
        let tcp_sum = checksum(&pkt[ihl..], pseudo);
        pkt[ihl + 16..ihl + 18].copy_from_slice(&tcp_sum.to_be_bytes());
        pkt
    }

    #[allow(clippy::too_many_arguments)]
    fn make_v6_tcp(
        src_ip: Ipv6Addr,
        src_port: u16,
        dst_ip: Ipv6Addr,
        dst_port: u16,
        seq: u32,
        ack: u32,
        flags: u8,
        payload: &[u8],
        with_hop_by_hop: bool,
    ) -> Vec<u8> {
        let ext_len = if with_hop_by_hop { 8 } else { 0 };
        let l4_offset = 40 + ext_len;
        let tcp_len = 20 + payload.len();
        let mut pkt = vec![0u8; l4_offset + tcp_len];
        pkt[0..4].copy_from_slice(&[0x60, 0, 0, 0]);
        pkt[4..6].copy_from_slice(&((ext_len + tcp_len) as u16).to_be_bytes());
        pkt[6] = if with_hop_by_hop { 0 } else { 6 };
        pkt[7] = 64;
        pkt[8..24].copy_from_slice(&src_ip.octets());
        pkt[24..40].copy_from_slice(&dst_ip.octets());
        if with_hop_by_hop {
            pkt[40] = 6;
            pkt[41] = 0; // 8 bytes total
        }
        write_tcp_header(
            &mut pkt[l4_offset..l4_offset + 20],
            src_port,
            dst_port,
            seq,
            ack,
            flags,
        );
        pkt[l4_offset + 14..l4_offset + 16].copy_from_slice(&65535u16.to_be_bytes());
        pkt[l4_offset + 20..].copy_from_slice(payload);
        let pseudo =
            partial_sum(&src_ip.octets()) + partial_sum(&dst_ip.octets()) + (tcp_len as u32) + 6u32;
        let tcp_sum = checksum(&pkt[l4_offset..], pseudo);
        pkt[l4_offset + 16..l4_offset + 18].copy_from_slice(&tcp_sum.to_be_bytes());
        pkt
    }

    #[test]
    fn incremental_checksum_matches_full_rfc1071_across_edge_cases() {
        for (src, dst, opts, payload) in [
            (
                Ipv4Addr::new(198, 18, 0, 2),
                Ipv4Addr::new(93, 184, 216, 34),
                &[][..],
                &b"hello"[..], // odd length
            ),
            (
                Ipv4Addr::new(172, 20, 10, 4),
                Ipv4Addr::new(255, 255, 0, 0),
                &[0x01, 0x01, 0x01, 0x01][..], // IHL = 24
                &[0xff, 0xff, 0x7f, 0xff, 0x80, 0x00, 0x00, 0x00][..],
            ),
            (
                Ipv4Addr::new(0, 0, 0, 1),
                Ipv4Addr::new(127, 255, 255, 254),
                &[][..],
                &[][..],
            ),
        ] {
            let mut pkt = make_v4_tcp(src, 0x7fff, dst, 0xffff, 123, 0, TCP_SYN, payload, opts);
            let ihl = 20 + opts.len();
            rewrite_v4_tcp(
                &mut pkt,
                ihl,
                Ipv4Addr::new(198, 18, 0, 1),
                10000,
                Ipv4Addr::new(198, 18, 0, 2),
                45678,
            );
            let ip = Ipv4Packet::new_checked(&pkt).unwrap();
            assert!(ip.verify_checksum());
            let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
            assert!(tcp.verify_checksum(
                &IpAddress::Ipv4(Ipv4Addr::new(198, 18, 0, 1)),
                &IpAddress::Ipv4(Ipv4Addr::new(198, 18, 0, 2)),
            ));
        }

        for with_hbh in [false, true] {
            let src: Ipv6Addr = "2001:db8::abcd".parse().unwrap();
            let dst: Ipv6Addr = "2606:4700:4700::1111".parse().unwrap();
            let mut pkt = make_v6_tcp(
                src,
                54321,
                dst,
                443,
                42,
                0,
                TCP_SYN,
                b"odd-len-payload",
                with_hbh,
            );
            let l4_offset = if with_hbh { 48 } else { 40 };
            rewrite_v6_tcp(
                &mut pkt,
                l4_offset,
                "fdfe:dcba:9876::1".parse().unwrap(),
                10001,
                "fdfe:dcba:9876::2".parse().unwrap(),
                50000,
            );
            let tcp = TcpPacket::new_checked(&pkt[l4_offset..]).unwrap();
            assert!(tcp.verify_checksum(
                &IpAddress::Ipv6("fdfe:dcba:9876::1".parse().unwrap()),
                &IpAddress::Ipv6("fdfe:dcba:9876::2".parse().unwrap()),
            ));
        }
    }

    #[tokio::test]
    async fn nat_4tuple_hotspot_ios_dns_and_closing_reuse() {
        let mut sys = SystemTcp::bind(ios_addrs(), true, Budget::HOSTED)
            .await
            .unwrap();
        let now = Instant::now();
        let listener_v4 = sys.port_v4();

        // Non-local hotspot client -> remote IPv4
        let client_ip = Ipv4Addr::new(172, 20, 10, 4);
        let target_ip = Ipv4Addr::new(93, 184, 216, 34);
        let mut syn = make_v4_tcp(client_ip, 51234, target_ip, 443, 100, 0, TCP_SYN, &[], &[]);
        let PacketAction::NewSynRewritten {
            generation: gen1, ..
        } = sys.process_packet(&mut syn, false, now)
        else {
            panic!("expected NewSynRewritten");
        };
        let ip = Ipv4Packet::new_checked(&syn).unwrap();
        assert_eq!(ip.src_addr(), Ipv4Addr::new(198, 18, 0, 1));
        assert_eq!(ip.dst_addr(), Ipv4Addr::new(198, 18, 0, 2));
        let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
        let nat_port = tcp.src_port();
        assert_eq!(tcp.dst_port(), listener_v4);
        assert_eq!(sys.active_count(), 1);

        // Retransmitted SYN keeps the same nat_port.
        let mut syn_dup = make_v4_tcp(client_ip, 51234, target_ip, 443, 100, 0, TCP_SYN, &[], &[]);
        assert!(matches!(
            sys.process_packet(&mut syn_dup, false, now),
            PacketAction::ForwardRewritten
        ));
        assert_eq!(
            TcpPacket::new_checked(Ipv4Packet::new_checked(&syn_dup).unwrap().payload())
                .unwrap()
                .src_port(),
            nat_port
        );

        // Kernel SYN-ACK return rewrites back to original 4-tuple.
        let mut syn_ack = make_v4_tcp(
            Ipv4Addr::new(198, 18, 0, 2),
            listener_v4,
            Ipv4Addr::new(198, 18, 0, 1),
            nat_port,
            200,
            101,
            TCP_SYN | TCP_ACK,
            &[],
            &[],
        );
        assert!(matches!(
            sys.process_packet(&mut syn_ack, false, now),
            PacketAction::ForwardRewritten
        ));
        let ret_ip = Ipv4Packet::new_checked(&syn_ack).unwrap();
        assert!(ret_ip.verify_checksum());
        assert_eq!(ret_ip.src_addr(), target_ip);
        assert_eq!(ret_ip.dst_addr(), client_ip);
        let ret_tcp = TcpPacket::new_checked(ret_ip.payload()).unwrap();
        assert_eq!(ret_tcp.src_port(), 443);
        assert_eq!(ret_tcp.dst_port(), 51234);
        assert!(ret_tcp.verify_checksum(&IpAddress::Ipv4(target_ip), &IpAddress::Ipv4(client_ip)));

        // Mark accepted and verify it survives long idle expiry (10 minutes).
        let (acc_gen, flow) = sys.nat4.accept_port(nat_port, now).unwrap();
        assert_eq!(acc_gen, gen1);
        assert_eq!(flow.client_ip, client_ip);
        sys.expire(now + Duration::from_secs(600));
        assert_eq!(sys.active_count(), 1);

        // iOS DNS-over-TCP to 198.18.0.1:53 (same IP as peer_v4!) is accepted.
        let mut dns_syn = make_v4_tcp(
            Ipv4Addr::new(198, 18, 0, 2),
            55123,
            Ipv4Addr::new(198, 18, 0, 1),
            53,
            500,
            0,
            TCP_SYN,
            &[],
            &[],
        );
        assert!(matches!(
            sys.process_packet(&mut dns_syn, false, now),
            PacketAction::NewSynRewritten { .. }
        ));
        assert_eq!(sys.active_count(), 2);

        // Session finish transitions first flow to Closing; trailing client FIN/ACK
        // still forwards cleanly without a spurious RST, and a new SYN allocates a new nat_port.
        sys.session_finished(false, nat_port, gen1, now);
        assert_eq!(sys.active_count(), 1);
        let mut trailing_fin = make_v4_tcp(
            client_ip,
            51234,
            target_ip,
            443,
            101,
            201,
            TCP_FIN | TCP_ACK,
            &[],
            &[],
        );
        assert!(matches!(
            sys.process_packet(&mut trailing_fin, false, now),
            PacketAction::ForwardRewritten
        ));
        assert_eq!(
            TcpPacket::new_checked(Ipv4Packet::new_checked(&trailing_fin).unwrap().payload())
                .unwrap()
                .src_port(),
            nat_port
        );
        let mut syn_new = make_v4_tcp(client_ip, 51234, target_ip, 443, 999, 0, TCP_SYN, &[], &[]);
        assert!(matches!(
            sys.process_packet(&mut syn_new, false, now),
            PacketAction::NewSynRewritten { .. }
        ));
        let new_port = TcpPacket::new_checked(Ipv4Packet::new_checked(&syn_new).unwrap().payload())
            .unwrap()
            .src_port();
        assert_ne!(new_port, nat_port);
    }

    #[tokio::test]
    async fn shedding_limit_and_stale_packets_emit_valid_resets() {
        let mut budget = Budget::HOSTED;
        budget.max_tcp = 1;
        let mut sys = SystemTcp::bind(loopback_listener_addrs(), false, budget)
            .await
            .unwrap();
        let now = Instant::now();
        let src = Ipv4Addr::new(198, 18, 0, 1);
        let dst = Ipv4Addr::new(1, 1, 1, 1);

        // Shedding SYN emits RST|ACK.
        let mut shed_syn = make_v4_tcp(src, 40001, dst, 443, 777, 0, TCP_SYN, &[], &[]);
        let PacketAction::RefusedSyn(rst_ack) = sys.process_packet(&mut shed_syn, true, now) else {
            panic!("expected RefusedSyn");
        };
        let ip = Ipv4Packet::new_checked(&rst_ack).unwrap();
        assert!(ip.verify_checksum());
        let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
        assert!(tcp.rst() && tcp.ack());
        assert_eq!(tcp.ack_number().0, 778);
        assert!(tcp.verify_checksum(&IpAddress::Ipv4(dst), &IpAddress::Ipv4(src)));

        // Fill max_tcp = 1, second SYN emits RST|ACK.
        let mut ok_syn = make_v4_tcp(src, 40002, dst, 443, 10, 0, TCP_SYN, &[], &[]);
        assert!(matches!(
            sys.process_packet(&mut ok_syn, false, now),
            PacketAction::NewSynRewritten { .. }
        ));
        let mut full_syn = make_v4_tcp(src, 40003, dst, 443, 20, 0, TCP_SYN, &[], &[]);
        assert!(matches!(
            sys.process_packet(&mut full_syn, false, now),
            PacketAction::RefusedSyn(_)
        ));

        // Unknown mid-stream ACK emits RST.
        let mut stale_ack = make_v4_tcp(src, 40004, dst, 443, 55, 99, TCP_ACK, &[], &[]);
        let PacketAction::SendControl(rst) = sys.process_packet(&mut stale_ack, false, now) else {
            panic!("expected SendControl RST");
        };
        let tcp = TcpPacket::new_checked(Ipv4Packet::new_checked(&rst).unwrap().payload()).unwrap();
        assert!(tcp.rst() && !tcp.ack());
        assert_eq!(tcp.seq_number().0, 99);

        // Corrupted checksum on unknown non-SYN packet is dropped rather than injecting RST.
        let mut bad_ack = make_v4_tcp(src, 40005, dst, 443, 55, 99, TCP_ACK, &[], &[]);
        bad_ack[20 + 16] ^= 0xff;
        assert!(matches!(
            sys.process_packet(&mut bad_ack, false, now),
            PacketAction::Drop
        ));
    }

    #[tokio::test]
    async fn bidirectional_fin_and_idle_timeout_reclaim_active_flows_and_disabled_v6_passes_through()
     {
        let addrs = loopback_listener_addrs();
        let mut sys = SystemTcp::bind(addrs, false, Budget::HOSTED).await.unwrap();
        assert!(sys.listener_v6().is_none());
        let now = Instant::now();

        // When IPv6 listener is absent, IPv6 TCP packets pass through to smoltcp.
        let mut v6_syn = make_v6_tcp(
            Ipv6Addr::LOCALHOST,
            50000,
            "2001:db8::1".parse().unwrap(),
            443,
            1,
            0,
            TCP_SYN,
            &[],
            false,
        );
        assert!(matches!(
            sys.process_packet(&mut v6_syn, false, now),
            PacketAction::PassThrough
        ));

        // Establish two IPv4 flows.
        let src = Ipv4Addr::new(198, 18, 0, 1);
        let dst = Ipv4Addr::new(93, 184, 216, 34);
        let mut syn1 = make_v4_tcp(src, 41001, dst, 443, 10, 0, TCP_SYN, &[], &[]);
        assert!(matches!(
            sys.process_packet(&mut syn1, false, now),
            PacketAction::NewSynRewritten { .. }
        ));
        let port1 = TcpPacket::new_checked(Ipv4Packet::new_checked(&syn1).unwrap().payload())
            .unwrap()
            .src_port();
        sys.nat4.accept_port(port1, now).unwrap();

        let mut syn2 = make_v4_tcp(src, 41002, dst, 443, 20, 0, TCP_SYN, &[], &[]);
        assert!(matches!(
            sys.process_packet(&mut syn2, false, now),
            PacketAction::NewSynRewritten { .. }
        ));
        let port2 = TcpPacket::new_checked(Ipv4Packet::new_checked(&syn2).unwrap().payload())
            .unwrap()
            .src_port();
        sys.nat4.accept_port(port2, now).unwrap();
        assert_eq!(sys.active_count(), 2);

        // Bidirectional FIN on flow 1 transitions Active -> Closing immediately.
        let mut client_fin = make_v4_tcp(src, 41001, dst, 443, 11, 1, TCP_FIN | TCP_ACK, &[], &[]);
        assert!(matches!(
            sys.process_packet(&mut client_fin, false, now),
            PacketAction::ForwardRewritten
        ));
        assert_eq!(sys.active_count(), 2);
        let mut kernel_fin = make_v4_tcp(
            Ipv4Addr::LOCALHOST,
            sys.port_v4(),
            Ipv4Addr::new(198, 18, 0, 2),
            port1,
            1,
            12,
            TCP_FIN | TCP_ACK,
            &[],
            &[],
        );
        assert!(matches!(
            sys.process_packet(&mut kernel_fin, false, now),
            PacketAction::ForwardRewritten
        ));
        assert_eq!(sys.active_count(), 1);

        // Flow 2 stays alive at 600s, then expires at ACTIVE_IDLE_TIMEOUT (3600s).
        sys.expire(now + Duration::from_secs(600));
        assert_eq!(sys.active_count(), 1);
        sys.expire(now + ACTIVE_IDLE_TIMEOUT);
        assert_eq!(sys.active_count(), 0);
    }

    #[tokio::test]
    async fn active_rst_aborts_task_guards_generation_and_rejects_syn_fin() {
        let mut sys = SystemTcp::bind(loopback_listener_addrs(), false, Budget::HOSTED)
            .await
            .unwrap();
        let now = Instant::now();
        let src = Ipv4Addr::new(198, 18, 0, 2);
        let dst = Ipv4Addr::new(93, 184, 216, 34);

        // SYN|FIN does not allocate NAT state (unlike a pure SYN).
        let mut syn_fin = make_v4_tcp(src, 42001, dst, 443, 1, 0, TCP_SYN | TCP_FIN, &[], &[]);
        assert!(matches!(
            sys.process_packet(&mut syn_fin, false, now),
            PacketAction::SendControl(_) | PacketAction::Drop
        ));
        assert_eq!(sys.active_count(), 0);

        // New SYN + rollback_new_syn restores active_count and by_flow.
        let mut rb_syn = make_v4_tcp(src, 42002, dst, 443, 1, 0, TCP_SYN, &[], &[]);
        let PacketAction::NewSynRewritten {
            nat_port: rb_port,
            generation: rb_gen,
            ..
        } = sys.process_packet(&mut rb_syn, false, now)
        else {
            panic!("expected NewSynRewritten");
        };
        assert_eq!(sys.active_count(), 1);
        sys.rollback_new_syn(false, rb_port, rb_gen);
        assert_eq!(sys.active_count(), 0);

        // Piggyback FIN while still in NatState::Syn is preserved across accept_port.
        let mut syn1 = make_v4_tcp(src, 42003, dst, 443, 10, 0, TCP_SYN, &[], &[]);
        let PacketAction::NewSynRewritten {
            nat_port: port1,
            generation: gen1,
            ..
        } = sys.process_packet(&mut syn1, false, now)
        else {
            panic!("expected NewSynRewritten");
        };
        let mut syn_fin_pkt = make_v4_tcp(src, 42003, dst, 443, 11, 1, TCP_FIN | TCP_ACK, &[], &[]);
        assert!(matches!(
            sys.process_packet(&mut syn_fin_pkt, false, now),
            PacketAction::ForwardRewritten
        ));
        let (acc_gen, _) = sys.nat4.accept_port(port1, now).unwrap();
        assert_eq!(acc_gen, gen1);
        // Duplicate accept_port on an already Active entry must return None.
        assert!(sys.nat4.accept_port(port1, now).is_none());

        // Attach a sleeping task to verify valid client RST aborts it.
        let task = tokio::spawn(std::future::pending::<()>());
        let abort_handle = task.abort_handle();
        sys.attach_session_task(false, port1, gen1, abort_handle);

        // Corrupted checksum RST is dropped and keeps entry Active.
        let mut bad_rst = make_v4_tcp(src, 42003, dst, 443, 12, 1, TCP_RST | TCP_ACK, &[], &[]);
        bad_rst[20 + 16] ^= 0xff;
        assert!(matches!(
            sys.process_packet(&mut bad_rst, false, now),
            PacketAction::Drop
        ));
        assert_eq!(sys.active_count(), 1);
        assert!(!task.is_finished());

        // Valid client RST forwards to kernel, marks Closing, and aborts task.
        let mut good_rst = make_v4_tcp(src, 42003, dst, 443, 12, 1, TCP_RST | TCP_ACK, &[], &[]);
        assert!(matches!(
            sys.process_packet(&mut good_rst, false, now),
            PacketAction::ForwardRewritten
        ));
        assert_eq!(sys.active_count(), 0);
        let join_err = task.await.unwrap_err();
        assert!(join_err.is_cancelled());

        // Reusing the same 4-tuple allocates a new nat_port and higher generation.
        let mut syn2 = make_v4_tcp(src, 42003, dst, 443, 50, 0, TCP_SYN, &[], &[]);
        let PacketAction::NewSynRewritten {
            nat_port: port2,
            generation: gen2,
            ..
        } = sys.process_packet(&mut syn2, false, now)
        else {
            panic!("expected NewSynRewritten");
        };
        assert_ne!(port2, port1);
        assert_ne!(gen2, gen1);
        assert_eq!(sys.active_count(), 1);

        // Stale session_finished with gen1 cannot touch port1/port2.
        sys.session_finished(false, port2, gen1, now);
        assert_eq!(sys.active_count(), 1);
    }

    #[tokio::test]
    async fn icmp_error_pmtud_v4_translates_bidirectionally() {
        let mut sys = SystemTcp::bind(loopback_listener_addrs(), false, Budget::HOSTED)
            .await
            .unwrap();
        let now = Instant::now();
        let client_ip = Ipv4Addr::new(198, 18, 0, 2);
        let target_ip = Ipv4Addr::new(93, 184, 216, 34);
        let mut syn = make_v4_tcp(client_ip, 51000, target_ip, 443, 1, 0, TCP_SYN, &[], &[]);
        let PacketAction::NewSynRewritten { nat_port, .. } =
            sys.process_packet(&mut syn, false, now)
        else {
            panic!("expected NewSynRewritten");
        };

        // Direction B: downstream router sends Fragmentation Needed for target->client packet.
        let quoted = make_v4_tcp(
            target_ip,
            443,
            client_ip,
            51000,
            100,
            2,
            TCP_ACK,
            b"payload",
            &[],
        );
        let mut ptb_in = crate::icmp::build_packet_too_big(
            &quoted,
            std::net::IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            1320,
        )
        .unwrap();
        assert!(matches!(
            sys.process_packet(&mut ptb_in, false, now),
            PacketAction::ForwardRewritten
        ));
        assert_eq!(
            Ipv4Addr::new(ptb_in[12], ptb_in[13], ptb_in[14], ptb_in[15]),
            sys.addrs.peer_v4
        );
        assert_eq!(
            Ipv4Addr::new(ptb_in[16], ptb_in[17], ptb_in[18], ptb_in[19]),
            sys.addrs.local_v4
        );
        assert_eq!(u16::from_be_bytes([ptb_in[26], ptb_in[27]]), 1320);
        assert_eq!(
            Ipv4Addr::new(ptb_in[40], ptb_in[41], ptb_in[42], ptb_in[43]),
            sys.addrs.local_v4
        );
        assert_eq!(
            Ipv4Addr::new(ptb_in[44], ptb_in[45], ptb_in[46], ptb_in[47]),
            sys.addrs.peer_v4
        );
        assert_eq!(u16::from_be_bytes([ptb_in[48], ptb_in[49]]), sys.port_v4());
        assert_eq!(u16::from_be_bytes([ptb_in[50], ptb_in[51]]), nat_port);
        assert!(Ipv4Packet::new_checked(&ptb_in).unwrap().verify_checksum());
        assert_eq!(checksum(&ptb_in[20..], 0), 0);
        assert!(
            Ipv4Packet::new_checked(&ptb_in[28..])
                .unwrap()
                .verify_checksum()
        );

        // Direction A: kernel sends Fragmentation Needed back to peer_v4:nat_port
        // in response to a packet from peer_v4:nat_port -> local_v4:port_v4.
        let kernel_quoted = make_v4_tcp(
            sys.addrs.peer_v4,
            nat_port,
            sys.addrs.local_v4,
            sys.port_v4(),
            200,
            2,
            TCP_ACK,
            b"abc",
            &[],
        );
        let mut ptb_out = crate::icmp::build_packet_too_big(
            &kernel_quoted,
            std::net::IpAddr::V4(sys.addrs.local_v4),
            1280,
        )
        .unwrap();
        assert!(matches!(
            sys.process_packet(&mut ptb_out, false, now),
            PacketAction::ForwardRewritten
        ));
        assert_eq!(
            Ipv4Addr::new(ptb_out[12], ptb_out[13], ptb_out[14], ptb_out[15]),
            target_ip
        );
        assert_eq!(
            Ipv4Addr::new(ptb_out[16], ptb_out[17], ptb_out[18], ptb_out[19]),
            client_ip
        );
        assert_eq!(
            Ipv4Addr::new(ptb_out[40], ptb_out[41], ptb_out[42], ptb_out[43]),
            client_ip
        );
        assert_eq!(
            Ipv4Addr::new(ptb_out[44], ptb_out[45], ptb_out[46], ptb_out[47]),
            target_ip
        );
        assert_eq!(u16::from_be_bytes([ptb_out[48], ptb_out[49]]), 51000);
        assert_eq!(u16::from_be_bytes([ptb_out[50], ptb_out[51]]), 443);
        assert!(Ipv4Packet::new_checked(&ptb_out).unwrap().verify_checksum());
        assert_eq!(checksum(&ptb_out[20..], 0), 0);

        // Corrupted checksum is dropped.
        let mut bad = ptb_out;
        bad[22] ^= 0xff;
        assert!(matches!(
            sys.process_packet(&mut bad, false, now),
            PacketAction::Drop
        ));
    }

    #[tokio::test]
    async fn icmp_error_pmtud_v6_translates_bidirectionally() {
        let mut sys = SystemTcp::bind(loopback_listener_addrs(), true, Budget::HOSTED)
            .await
            .unwrap();
        let now = Instant::now();
        let client_ip: Ipv6Addr = "fdfe:dcba:9876::2".parse().unwrap();
        let target_ip: Ipv6Addr = "2606:4700:4700::1111".parse().unwrap();
        let mut syn = make_v6_tcp(client_ip, 51001, target_ip, 443, 1, 0, TCP_SYN, &[], false);
        let PacketAction::NewSynRewritten { nat_port, .. } =
            sys.process_packet(&mut syn, false, now)
        else {
            panic!("expected NewSynRewritten");
        };

        // Direction B: downstream router sends ICMPv6 Packet Too Big.
        let quoted = make_v6_tcp(
            target_ip, 443, client_ip, 51001, 10, 2, TCP_ACK, b"hello", false,
        );
        let router_ip: Ipv6Addr = "2001:db8::1".parse().unwrap();
        let mut ptb_in =
            crate::icmp::build_packet_too_big(&quoted, std::net::IpAddr::V6(router_ip), 1280)
                .unwrap();
        assert!(matches!(
            sys.process_packet(&mut ptb_in, false, now),
            PacketAction::ForwardRewritten
        ));
        assert_eq!(&ptb_in[8..24], &sys.addrs.peer_v6.octets());
        assert_eq!(&ptb_in[24..40], &sys.addrs.local_v6.octets());
        assert_eq!(&ptb_in[56..72], &sys.addrs.local_v6.octets());
        assert_eq!(&ptb_in[72..88], &sys.addrs.peer_v6.octets());
        assert_eq!(u16::from_be_bytes([ptb_in[88], ptb_in[89]]), sys.port_v6());
        assert_eq!(u16::from_be_bytes([ptb_in[90], ptb_in[91]]), nat_port);
        let pseudo_in = partial_sum(&sys.addrs.peer_v6.octets())
            + partial_sum(&sys.addrs.local_v6.octets())
            + ((ptb_in.len() - 40) as u32)
            + 58u32;
        assert_eq!(checksum(&ptb_in[40..], pseudo_in), 0);

        // Direction A: kernel sends ICMPv6 Packet Too Big back to peer_v6:nat_port
        // in response to a packet from peer_v6:nat_port -> local_v6:port_v6.
        let kernel_quoted = make_v6_tcp(
            sys.addrs.peer_v6,
            nat_port,
            sys.addrs.local_v6,
            sys.port_v6(),
            20,
            2,
            TCP_ACK,
            b"world",
            false,
        );
        let mut ptb_out = crate::icmp::build_packet_too_big(
            &kernel_quoted,
            std::net::IpAddr::V6(sys.addrs.local_v6),
            1280,
        )
        .unwrap();
        assert!(matches!(
            sys.process_packet(&mut ptb_out, false, now),
            PacketAction::ForwardRewritten
        ));
        assert_eq!(&ptb_out[8..24], &target_ip.octets());
        assert_eq!(&ptb_out[24..40], &client_ip.octets());
        assert_eq!(&ptb_out[56..72], &client_ip.octets());
        assert_eq!(&ptb_out[72..88], &target_ip.octets());
        assert_eq!(u16::from_be_bytes([ptb_out[88], ptb_out[89]]), 51001);
        assert_eq!(u16::from_be_bytes([ptb_out[90], ptb_out[91]]), 443);
        let pseudo_out = partial_sum(&target_ip.octets())
            + partial_sum(&client_ip.octets())
            + ((ptb_out.len() - 40) as u32)
            + 58u32;
        assert_eq!(checksum(&ptb_out[40..], pseudo_out), 0);
    }
}
