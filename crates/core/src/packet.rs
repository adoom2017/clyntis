//! Raw IP to proxy-session adapter. smoltcp owns TCP/IP protocol state.
#[path = "direct_udp.rs"]
mod direct_udp;
#[path = "packet_ipv6.rs"]
mod ipv6;
#[path = "udp_table.rs"]
mod udp_table;
use crate::{
    Core,
    memory::{self, MIB},
};
use anyhow::{Result, ensure};
use clyntis_platform::{PacketIo, TrySendPacket};
use clyntis_protocol::Target;
#[cfg(test)]
use smoltcp::socket::udp;
use smoltcp::{
    iface::{Config, Interface, PollResult, SocketHandle, SocketSet},
    phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken},
    socket::tcp,
    time::{Duration as NetDuration, Instant as NetInstant},
    wire::{
        HardwareAddress, IpAddress, IpCidr, IpEndpoint, IpProtocol, IpVersion, Ipv4Packet,
        Ipv6Packet, TcpPacket, UdpPacket,
    },
};
use std::{
    collections::{HashMap, VecDeque},
    io,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    sync::{Notify, mpsc},
    task::JoinSet,
    time::Instant,
};
use tokio_util::{sync::PollSender, task::AbortOnDropHandle};
use udp_table::{Admit, Drops, UdpTable};

const CHUNK: usize = 8192;
/// How often the memory guard samples the footprint.
const GUARD_EVERY: Duration = Duration::from_millis(75);
/// Longest the packet loop sleeps with nothing due: the period of its
/// housekeeping (fragment and UDP expiry, refusal cleanup, summaries).
const IDLE_WAKE: Duration = Duration::from_secs(1);

// Shared with the host diagnostic ABI in clyntis.h.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub(crate) enum Phase {
    Stopped = 0,
    Waiting = 1,
    Ingress = 2,
    Maintenance = 3,
    Smoltcp = 4,
    Sessions = 5,
    Replies = 6,
}

/// Per-flow limits. Hosted packet tunnels (the iOS Network Extension) are
/// killed above ~50 MiB, and an app opening many QUIC/DNS destinations at once
/// used to exhaust that with 128 KiB of UDP buffers per destination; there the
/// tunnel keeps smaller buffers and fewer flows, dropping new flows at the cap
/// (clients retry) rather than being terminated.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) struct Budget {
    pub(crate) max_tcp: usize,
    max_udp: usize,
    max_udp_per_source: usize,
    max_ports: usize,
    /// smoltcp receive and send buffer, each, per TCP flow.
    tcp_buffer: usize,
    /// smoltcp receive and send payload storage, each, per UDP destination.
    udp_buffer: usize,
    udp_idle: Duration,
    udp_quic_idle: Duration,
    udp_unreplied_idle: Duration,
    direct_max_dests: usize,
    /// Chunks of up to CHUNK bytes queued per direction for each TCP flow.
    tcp_queue: usize,
    /// Datagrams queued for each UDP flow's session. A flow's opening burst
    /// (a QUIC window, a game's state) lands here before the session first
    /// runs, let alone has dialed; at 16, three quarters of a 64-datagram
    /// burst were dropped. Queues allocate as they fill.
    udp_queue: usize,
    /// Footprint levels in bytes (0 disables): log the load every second,
    /// refuse new flows, close every connection. See [`Guard`].
    trace_above: u64,
    shed_above: u64,
    close_above: u64,
}
impl Budget {
    /// Browsers, IDEs and sync clients together keep several hundred
    /// connections open; at 512 new ones were reset. Buffers are allocated
    /// zeroed (lazily mapped), so idle flows cost little of the worst case.
    const DESKTOP: Self = Self {
        max_tcp: 2048,
        max_udp: 512,
        max_udp_per_source: 128,
        max_ports: 256,
        tcp_buffer: 32 * 1024,
        udp_buffer: 65535,
        udp_idle: Duration::from_secs(120),
        udp_quic_idle: Duration::from_secs(120),
        udp_unreplied_idle: Duration::from_secs(20),
        direct_max_dests: 256,
        tcp_queue: 4,
        udp_queue: 128,
        trace_above: 0,
        shed_above: 0,
        close_above: 0,
    };
    /// Holds DNS answers (EDNS, 4 KiB) and bursts of QUIC datagrams at MTU 1280.
    pub(crate) const HOSTED: Self = Self {
        max_tcp: 256,
        max_udp: 256,
        max_udp_per_source: 64,
        max_ports: 128,
        tcp_buffer: 16 * 1024,
        udp_buffer: 16 * 1024,
        udp_idle: Duration::from_secs(60),
        udp_quic_idle: Duration::from_secs(30),
        udp_unreplied_idle: Duration::from_secs(15),
        direct_max_dests: 128,
        tcp_queue: 2,
        udp_queue: 32,
        trace_above: 32 * MIB,
        shed_above: 40 * MIB,
        close_above: 45 * MIB,
    };
    /// DNS clients use a fresh source port per query and retry within seconds,
    /// so a hijacked DNS flow needs no long idle period.
    fn dns_idle(self) -> Duration {
        self.udp_idle.min(Duration::from_secs(15))
    }
    /// Idle lifetime for a replied UDP flow/destination: hosted tunnels expire
    /// QUIC (UDP/443) zombies sooner than long-lived non-443 UDP sessions.
    fn udp_replied_idle(self, target_port: u16) -> Duration {
        if target_port == 443 {
            self.udp_quic_idle
        } else {
            self.udp_idle
        }
    }
    fn for_config(config: &clyntis_config::Config) -> Self {
        #[cfg(test)]
        if let Some(budget) = tests::BUDGET.get() {
            return budget;
        }
        if config.internal_host_packet_io {
            Self::HOSTED
        } else {
            Self::DESKTOP
        }
    }
}

/// Keeps a hosted tunnel under the jetsam limit: one was killed at 50 MiB
/// within two seconds of a steady 26 MiB while an app streamed video. Above
/// `trace_above` the load is logged when the footprint moved by a MiB (at
/// most every second) or every 30 s, to find what grew without flooding the
/// host's log; above
/// `shed_above` new flows are restricted; above `close_above`
/// every connection is closed, so apps reconnect instead of the VPN failing.
struct Guard {
    budget: Budget,
    sampled: Instant,
    logged: Option<Instant>,
    logged_footprint: u64,
    closed: Option<Instant>,
    /// When closing everything was last reported: repeats that closed and
    /// released nothing are logged at most once a minute.
    closed_logged: Option<Instant>,
    relieved: Option<Instant>,
    inspection_paused: bool,
    inspection_recovering: Option<Instant>,
    reconnect_slots: u8,
    shedding: bool,
    counts: GuardCounts,
}
/// Leaving the refusing state needs the footprint this far under
/// `shed_above`, so a footprint hovering at the line does not flip new flows
/// on and off.
const RECOVER_MARGIN: u64 = 2 * MIB;
const INSPECTION_PAUSE_ABOVE: u64 = 35 * MIB;
const INSPECTION_RECOVERY: Duration = Duration::from_secs(3);
/// While shedding, give app traffic a way back if there is at least 1 MiB
/// of headroom. Refill only on a fresh footprint sample.
const RECONNECTS_PER_SAMPLE: u8 = 2;
/// After closing everything, new flows wait at least this long: apps that
/// reconnect at once would rebuild the load just released.
const CLOSE_COOLDOWN: Duration = Duration::from_secs(3);
/// How often cache + allocator pressure relief runs while shedding stays active.
const RELIEF_EVERY: Duration = Duration::from_secs(2);
/// How often the guard acted since the TUN started, for its log lines.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct GuardCounts {
    refusing: u64,
    recovered: u64,
    closed: u64,
}
/// What the guard does for one footprint reading.
#[derive(Debug, PartialEq, Eq)]
struct Decision {
    /// The refusing state changed to this.
    shedding: Option<bool>,
    /// Close every connection and release the packet flows.
    close: bool,
}
#[derive(Debug)]
struct Load {
    tcp_flows: usize,
    udp_flows: usize,
    udp_ports: usize,
    queued_packets: usize,
    tasks: usize,
}
impl Guard {
    fn new(budget: Budget) -> Self {
        Self {
            budget,
            sampled: Instant::now(),
            logged: None,
            logged_footprint: 0,
            closed: None,
            closed_logged: None,
            relieved: None,
            inspection_paused: false,
            inspection_recovering: None,
            reconnect_slots: 0,
            shedding: false,
            counts: GuardCounts::default(),
        }
    }
    /// The guard's decision for `footprint` at `now`, apart from sampling so
    /// tests can feed it readings.
    fn decide(&mut self, footprint: u64, now: Instant) -> Decision {
        let close = footprint >= self.budget.close_above
            && self
                .closed
                .is_none_or(|at| now.duration_since(at) >= Duration::from_secs(5));
        if close {
            self.closed = Some(now);
            self.counts.closed += 1;
        }
        let cooling = self
            .closed
            .is_some_and(|at| now.duration_since(at) < CLOSE_COOLDOWN);
        let shedding = if self.shedding {
            footprint + RECOVER_MARGIN >= self.budget.shed_above || cooling
        } else {
            footprint >= self.budget.shed_above || close
        };
        let changed = shedding != self.shedding;
        if changed {
            self.shedding = shedding;
            if shedding {
                self.counts.refusing += 1;
            } else {
                self.counts.recovered += 1;
            }
        }
        Decision {
            shedding: changed.then_some(shedding),
            close,
        }
    }
    fn due(&self) -> bool {
        self.next_due().is_some_and(|at| Instant::now() >= at)
    }
    /// TCP may use the bounded `reconnect_slots` budget while shedding so
    /// background streams can reconnect without being starved by UDP bursts.
    fn refuses_new_tcp(&self) -> bool {
        self.shedding && self.reconnect_slots == 0
    }
    /// Non-DNS UDP is always refused while memory shedding is active and never
    /// consumes TCP's `reconnect_slots`.
    fn refuses_new_udp(&self) -> bool {
        self.shedding
    }
    fn admitted_tcp(&mut self) {
        if self.shedding {
            self.reconnect_slots = self.reconnect_slots.saturating_sub(1);
        }
    }
    /// When memory should next be sampled; never with tracing disabled.
    fn next_due(&self) -> Option<Instant> {
        (self.budget.trace_above > 0).then(|| self.sampled + GUARD_EVERY)
    }
    /// Samples memory and acts on it. Returns whether every connection was
    /// closed, so the loop releases its packet flows too.
    #[cfg(test)]
    fn check_at(
        &mut self,
        core: &Core,
        usage: Option<memory::Usage>,
        now: Instant,
        load: impl FnOnce() -> Load,
    ) -> bool {
        let (footprint, heap_used, heap_reserved) = match usage {
            Some(u) => (Some(u.footprint), u.heap_used, u.heap_reserved),
            None => (None, 0, 0),
        };
        self.check_footprint(core, footprint, now, || (heap_used, heap_reserved), load)
    }

    fn check_footprint(
        &mut self,
        core: &Core,
        footprint: Option<u64>,
        now: Instant,
        heap: impl FnOnce() -> (u64, u64),
        load: impl FnOnce() -> Load,
    ) -> bool {
        self.sampled = now;
        self.reconnect_slots = 0;
        let Some(footprint) = footprint else {
            return false;
        };
        let mib = |bytes: u64| format!("{:.1}", bytes as f64 / MIB as f64);
        let elapsed_since = |at: Option<Instant>, period: u64| {
            at.is_none_or(|at| now.saturating_duration_since(at) >= Duration::from_secs(period))
        };
        let decision = self.decide(footprint, now);
        if self.shedding
            && footprint < self.budget.close_above.saturating_sub(MIB)
            && self
                .closed
                .is_none_or(|at| now.saturating_duration_since(at) >= CLOSE_COOLDOWN)
        {
            self.reconnect_slots = RECONNECTS_PER_SAMPLE;
        }
        let inspection_paused = self.inspection_paused;
        if self.shedding || footprint >= INSPECTION_PAUSE_ABOVE {
            self.inspection_paused = true;
            self.inspection_recovering = None;
        } else if inspection_paused {
            if footprint < INSPECTION_PAUSE_ABOVE - RECOVER_MARGIN {
                let since = *self.inspection_recovering.get_or_insert(now);
                if now.saturating_duration_since(since) >= INSPECTION_RECOVERY {
                    self.inspection_paused = false;
                    self.inspection_recovering = None;
                }
            } else {
                self.inspection_recovering = None;
            }
        }
        let mut relieved_now = false;
        if self.inspection_paused != inspection_paused {
            core.mitm.set_memory_limited(self.inspection_paused);
            if self.inspection_paused {
                tracing::warn!(
                    footprint_mib = mib(footprint),
                    "memory rising; paused new HTTPS inspection"
                );
            } else {
                tracing::info!("memory stable; resumed HTTPS inspection");
            }
        }
        match decision.shedding {
            Some(true) => {
                let released = core.relieve_memory();
                self.relieved = Some(now);
                relieved_now = true;
                tracing::warn!(
                    footprint_mib = mib(footprint),
                    released_kib = released / 1024,
                    times = self.counts.refusing,
                    "memory high; limiting new connections"
                );
            }
            Some(false) => {
                self.relieved = None;
                tracing::warn!(
                    footprint_mib = mib(footprint),
                    times_refusing = self.counts.refusing,
                    times_closed = self.counts.closed,
                    "memory recovered; accepting new connections"
                );
            }
            None => {}
        }
        if decision.close {
            let closed = core.close_connections();
            let released = core.relieve_memory();
            self.relieved = Some(now);
            relieved_now = true;
            if closed > 0 || released >= MIB || elapsed_since(self.closed_logged, 60) {
                self.closed_logged = Some(now);
                tracing::warn!(
                    footprint_mib = mib(footprint),
                    closed,
                    released_kib = released / 1024,
                    times = self.counts.closed,
                    "memory critical; closed all connections"
                );
            }
        }
        // Relieve pressure before denying new flows, and retry as tasks drop buffers.
        if self.inspection_paused
            && !relieved_now
            && self
                .relieved
                .is_none_or(|at| now.saturating_duration_since(at) >= RELIEF_EVERY)
        {
            let released = if self.shedding {
                core.relieve_memory()
            } else {
                core.relieve_inspection_memory()
            };
            self.relieved = Some(now);
            if released >= MIB {
                tracing::info!(
                    footprint_mib = mib(footprint),
                    released_kib = released / 1024,
                    "memory relief reclaimed free pages"
                );
            }
        }
        if !self.inspection_paused && !self.shedding {
            self.relieved = None;
        }
        let moved = footprint.abs_diff(self.logged_footprint) >= MIB;
        if footprint >= self.budget.trace_above
            && elapsed_since(self.logged, 1)
            && (moved || elapsed_since(self.logged, 30))
        {
            self.logged = Some(now);
            self.logged_footprint = footprint;
            let (heap_used, heap_reserved) = heap();
            let load = load();
            tracing::warn!(
                footprint_mib = mib(footprint),
                heap_used_mib = mib(heap_used),
                heap_reserved_mib = mib(heap_reserved),
                https_inspections = core.mitm.active_inspections(),
                captured_body_kib = core.requests.captured_bytes() / 1024,
                connections = core.connection_count(),
                tcp_flows = load.tcp_flows,
                udp_flows = load.udp_flows,
                udp_ports = load.udp_ports,
                queued_packets = load.queued_packets,
                tasks = load.tasks,
                "memory load"
            );
        }
        decision.close
    }
}

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub(crate) struct Flow {
    pub(crate) source: IpEndpoint,
    pub(crate) target: IpEndpoint,
    pub(crate) tcp: bool,
}
struct TcpFlow {
    handle: SocketHandle,
    input: Option<mpsc::Sender<Vec<u8>>>,
    output: mpsc::Receiver<Vec<u8>>,
    pending: Option<(Vec<u8>, usize)>,
    eof: bool,
    created: Instant,
    closing_since: Option<Instant>,
    task: tokio::task::AbortHandle,
}
struct Reply {
    flow: Flow,
    /// The session that produced it (see `UdpTable::superseded`).
    generation: u64,
    payload: Vec<u8>,
    /// Set when produced by a multiplexed per-source direct UDP port.
    direct_key: Option<direct_udp::DirectSocketKey>,
}

enum TaskDone {
    Session {
        flow: Flow,
        generation: u64,
        result: Result<()>,
    },
    SystemTcp {
        ipv6: bool,
        nat_port: u16,
        generation: u64,
        flow: Flow,
        result: Result<()>,
    },
    UdpRouted {
        flow: Flow,
        result: Result<direct_udp::ResolvedUdp>,
    },
    DirectPort {
        key: direct_udp::DirectSocketKey,
        generation: u64,
        result: Result<()>,
    },
}
/// How often the TUN logs its UDP drop counters, when they changed.
const DROPS_LOG_EVERY: Duration = Duration::from_secs(30);

const TX_POOL_MAX_BUFFERS: usize = 64;
const TX_POOL_DEFAULT_CAP: usize = 2048;
const TX_POOL_MAX_CAP: usize = 4096;

pub(crate) struct TxPool(std::sync::Mutex<Vec<Vec<u8>>>);

pub(crate) static TX_POOL: TxPool = TxPool::new();

impl TxPool {
    const fn new() -> Self {
        Self(std::sync::Mutex::new(Vec::new()))
    }

    pub(crate) fn take(&self, len: usize) -> Vec<u8> {
        let mut buf = self
            .0
            .lock()
            .unwrap()
            .pop()
            .unwrap_or_else(|| Vec::with_capacity(len.max(TX_POOL_DEFAULT_CAP)));
        buf.clear();
        buf.resize(len, 0);
        buf
    }

    pub(crate) fn put(&self, mut buf: Vec<u8>) {
        if buf.capacity() == 0 || buf.capacity() > TX_POOL_MAX_CAP {
            return;
        }
        buf.clear();
        let mut pool = self.0.lock().unwrap();
        if pool.len() < TX_POOL_MAX_BUFFERS {
            pool.push(buf);
        }
    }

    fn clear(&self) {
        let mut pool = self.0.lock().unwrap();
        pool.clear();
        pool.shrink_to_fit();
    }
}

const INGRESS_POOL_MAX_BUFFERS: usize = 128;
const INGRESS_POOL_DEFAULT_CAP: usize = 2048;
const INGRESS_POOL_MAX_CAP: usize = 16 * 1024;

struct IngressPool(std::sync::Mutex<Vec<Vec<u8>>>);

static INGRESS_POOL: IngressPool = IngressPool::new();

impl IngressPool {
    const fn new() -> Self {
        Self(std::sync::Mutex::new(Vec::new()))
    }

    fn take_slice(&self, src: &[u8]) -> Vec<u8> {
        let mut buf = self
            .0
            .lock()
            .unwrap()
            .pop()
            .unwrap_or_else(|| Vec::with_capacity(src.len().max(INGRESS_POOL_DEFAULT_CAP)));
        buf.clear();
        buf.extend_from_slice(src);
        buf
    }

    pub(crate) fn put(&self, mut buf: Vec<u8>) {
        if buf.capacity() == 0 || buf.capacity() > INGRESS_POOL_MAX_CAP {
            return;
        }
        buf.clear();
        let mut pool = self.0.lock().unwrap();
        if pool.len() < INGRESS_POOL_MAX_BUFFERS {
            pool.push(buf);
        }
    }

    fn clear(&self) {
        let mut pool = self.0.lock().unwrap();
        pool.clear();
        pool.shrink_to_fit();
    }
}

pub(crate) fn relieve_memory() {
    TX_POOL.clear();
    INGRESS_POOL.clear();
}

#[derive(Debug)]
pub(crate) struct OutgoingPacket {
    pub(crate) bytes: Vec<u8>,
    pub(crate) from_rx: bool,
}

impl OutgoingPacket {
    #[inline]
    pub(crate) fn tx(bytes: Vec<u8>) -> Self {
        Self {
            bytes,
            from_rx: false,
        }
    }

    #[inline]
    pub(crate) fn forwarded(bytes: Vec<u8>) -> Self {
        Self {
            bytes,
            from_rx: true,
        }
    }
}

pub(crate) struct PacketDevice {
    pub(crate) incoming: VecDeque<Vec<u8>>,
    pub(crate) outgoing: mpsc::Sender<OutgoingPacket>,
    pub(crate) mtu: usize,
}
pub(crate) struct Receive(Vec<u8>);
pub(crate) enum Transmit {
    Reserved(mpsc::OwnedPermit<OutgoingPacket>),
    BestEffort(mpsc::Sender<OutgoingPacket>),
}
impl Device for PacketDevice {
    type RxToken<'a> = Receive;
    type TxToken<'a> = Transmit;
    fn receive(&mut self, _: NetInstant) -> Option<(Receive, Transmit)> {
        let packet = self.incoming.pop_front()?;
        // Do not block incoming packets (such as pure TCP ACKs) when `outgoing`
        // is full; only `transmit` reserves an outgoing slot for egress.
        Some((Receive(packet), Transmit::BestEffort(self.outgoing.clone())))
    }
    fn transmit(&mut self, _: NetInstant) -> Option<Transmit> {
        self.outgoing
            .clone()
            .try_reserve_owned()
            .ok()
            .map(Transmit::Reserved)
    }
    fn capabilities(&self) -> DeviceCapabilities {
        let mut capabilities = DeviceCapabilities::default();
        capabilities.medium = Medium::Ip;
        capabilities.max_transmission_unit = self.mtu;
        capabilities.max_burst_size = Some(64);
        capabilities
    }
}
impl RxToken for Receive {
    fn consume<R, F: FnOnce(&[u8]) -> R>(mut self, f: F) -> R {
        let result = f(&self.0);
        INGRESS_POOL.put(std::mem::take(&mut self.0));
        result
    }
}
impl Drop for Receive {
    fn drop(&mut self) {
        if self.0.capacity() > 0 {
            INGRESS_POOL.put(std::mem::take(&mut self.0));
        }
    }
}
impl TxToken for Transmit {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut bytes = TX_POOL.take(len);
        let result = f(&mut bytes);
        match self {
            Self::Reserved(permit) => {
                let _ = permit.send(OutgoingPacket::tx(bytes));
            }
            Self::BestEffort(sender) => {
                if let Err(
                    mpsc::error::TrySendError::Full(pkt) | mpsc::error::TrySendError::Closed(pkt),
                ) = sender.try_send(OutgoingPacket::tx(bytes))
                {
                    TX_POOL.put(pkt.bytes);
                }
            }
        }
        result
    }
}

#[derive(Default)]
struct TcpWake {
    notify: Notify,
    pending: AtomicBool,
}

impl TcpWake {
    fn notify_one(&self) {
        self.pending.store(true, Ordering::Release);
        self.notify.notify_one();
    }

    fn take_pending(&self) -> bool {
        self.pending.swap(false, Ordering::AcqRel)
    }

    async fn notified(&self) {
        self.notify.notified().await;
    }
}

fn should_poll_tcp(
    sleep_elapsed: bool,
    has_tcp_flows: bool,
    wake_pending: bool,
    overdue_timer: bool,
) -> bool {
    sleep_elapsed || (has_tcp_flows && (wake_pending || overdue_timer))
}

/// A TCP flow as seen by its proxy session. Every queue change wakes the
/// packet loop, so data queued between packets is forwarded at once instead
/// of waiting for the next packet or timer.
struct ChannelStream {
    input: mpsc::Receiver<Vec<u8>>,
    pending: Option<(Vec<u8>, usize)>,
    output: Option<PollSender<Vec<u8>>>,
    wake: Arc<TcpWake>,
}
impl crate::PeerReset for ChannelStream {}
impl AsyncRead for ChannelStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buffer.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if this.pending.is_none() {
            match this.input.poll_recv(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Ready(Some(bytes)) => {
                    this.pending = Some((bytes, 0));
                    this.wake.notify_one();
                }
            }
        }
        let (bytes, offset) = this.pending.as_mut().unwrap();
        let n = buffer.remaining().min(bytes.len() - *offset);
        buffer.put_slice(&bytes[*offset..*offset + n]);
        *offset += n;
        if *offset == bytes.len()
            && let Some((bytes, _)) = this.pending.take()
        {
            INGRESS_POOL.put(bytes);
        }
        Poll::Ready(Ok(()))
    }
}
impl Drop for ChannelStream {
    fn drop(&mut self) {
        if let Some((bytes, _)) = self.pending.take() {
            INGRESS_POOL.put(bytes);
        }
    }
}
impl AsyncWrite for ChannelStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let Some(output) = this.output.as_mut() else {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        };
        if bytes.is_empty() {
            return Poll::Ready(Ok(0));
        }
        match output.poll_reserve(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(_)) => Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
            Poll::Ready(Ok(())) => {
                let n = bytes.len().min(CHUNK);
                let buf = INGRESS_POOL.take_slice(&bytes[..n]);
                let sent = output.send_item(buf).map(|()| n).map_err(|err| {
                    if let Some(buf) = err.into_inner() {
                        INGRESS_POOL.put(buf);
                    }
                    io::ErrorKind::BrokenPipe.into()
                });
                this.wake.notify_one();
                Poll::Ready(sent)
            }
        }
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.output.take();
        this.wake.notify_one();
        Poll::Ready(Ok(()))
    }
}

/// Bounded IPv4 UDP fragment reassembly for Direct L3/L4 UDP NAT.
struct Ipv4Assembly {
    created: std::time::Instant,
    bytes: Vec<u8>,
    received: smoltcp::storage::Assembler,
    total: Option<usize>,
    rejected: bool,
}

#[derive(Default)]
struct Ipv4UdpReassembly {
    pending: HashMap<(std::net::Ipv4Addr, std::net::Ipv4Addr, u16), Ipv4Assembly>,
}

impl Ipv4UdpReassembly {
    const MAX_PACKETS: usize = 64;
    const MAX_PAYLOAD: usize = 65535 - 20;
    const LIFETIME: Duration = Duration::from_secs(30);

    fn expire(&mut self, now: std::time::Instant) {
        self.pending
            .retain(|_, value| now.duration_since(value.created) < Self::LIFETIME);
    }

    fn accept<'a>(
        &mut self,
        bytes: &'a [u8],
        now: std::time::Instant,
    ) -> Option<std::borrow::Cow<'a, [u8]>> {
        if bytes.first().copied()? >> 4 != 4 {
            return Some(std::borrow::Cow::Borrowed(bytes));
        }
        let ip = Ipv4Packet::new_checked(bytes).ok()?;
        let start = ((u16::from_be_bytes([bytes[6], bytes[7]]) & 0x1fff) as usize) * 8;
        let more = ip.more_frags();
        if ip.next_header() != IpProtocol::Udp || (start == 0 && !more) {
            return Some(std::borrow::Cow::Borrowed(bytes));
        }
        if !ip.verify_checksum() {
            return None;
        }
        let payload = ip.payload();
        let end = start.checked_add(payload.len())?;
        self.expire(now);
        let key = (ip.src_addr(), ip.dst_addr(), ip.ident());
        if !self.pending.contains_key(&key) {
            if self.pending.len() >= Self::MAX_PACKETS {
                return None;
            }
            self.pending.insert(
                key,
                Ipv4Assembly {
                    created: now,
                    bytes: Vec::with_capacity(end.min(2048)),
                    received: smoltcp::storage::Assembler::new(),
                    total: None,
                    rejected: false,
                },
            );
        }
        let value = self.pending.get_mut(&key)?;
        if value.rejected {
            return None;
        }
        let invalid = payload.is_empty()
            || (more && !payload.len().is_multiple_of(8))
            || end > Self::MAX_PAYLOAD
            || value.total.is_some_and(|total| {
                end > total || (!more && end != total) || (more && end >= total)
            })
            || (!more && value.received.iter_data(0).any(|(_, to)| to > end))
            || value
                .received
                .iter_data(0)
                .any(|(from, to)| start < to && end > from);
        if invalid || value.received.add(start, payload.len()).is_err() {
            value.rejected = true;
            value.bytes = Vec::new();
            return None;
        }
        if end > value.bytes.len() {
            value.bytes.resize(end, 0);
        }
        value.bytes[start..end].copy_from_slice(payload);
        if !more {
            value.total = Some(end);
        }
        let total = value.total?;
        if value.received.peek_front() != total {
            return None;
        }
        let value = self.pending.remove(&key)?;
        let mut out = vec![0u8; 20 + total];
        write_ipv4_header(&mut out[..20], key.0.octets(), key.1.octets(), 17, total);
        out[20..].copy_from_slice(&value.bytes[..total]);
        Some(std::borrow::Cow::Owned(out))
    }
}

#[inline]
fn is_tcp_ip_packet(bytes: &[u8]) -> bool {
    match bytes.first().map(|b| b >> 4) {
        Some(4) if bytes.len() >= 20 => bytes[9] == 6,
        Some(6) if bytes.len() >= 40 => {
            let payload_len = u16::from_be_bytes([bytes[4], bytes[5]]) as usize;
            let total_len = 40 + payload_len;
            total_len <= bytes.len()
                && crate::tcp_nat::parse_ipv6_l4(bytes, total_len)
                    .is_some_and(|(proto, _)| proto == 6)
        }
        _ => false,
    }
}

#[cfg(test)]
fn sniff(bytes: &[u8]) -> Option<(Flow, bool)> {
    sniff_packet(bytes).map(|(flow, syn, _)| (flow, syn))
}

fn sniff_packet(bytes: &[u8]) -> Option<(Flow, bool, &[u8])> {
    let (source, target, mut protocol, mut payload) = match IpVersion::of_packet(bytes).ok()? {
        IpVersion::Ipv4 => {
            let packet = Ipv4Packet::new_checked(bytes).ok()?;
            if packet.frag_offset() != 0 || !packet.verify_checksum() {
                return None;
            }
            (
                packet.src_addr().into(),
                packet.dst_addr().into(),
                packet.next_header(),
                packet.payload(),
            )
        }
        IpVersion::Ipv6 => {
            let packet = Ipv6Packet::new_checked(bytes).ok()?;
            (
                packet.src_addr().into(),
                packet.dst_addr().into(),
                packet.next_header(),
                packet.payload(),
            )
        }
    };
    for _ in 0..8 {
        if !matches!(
            protocol,
            IpProtocol::HopByHop | IpProtocol::Ipv6Opts | IpProtocol::Ipv6Route
        ) {
            break;
        }
        let extension = smoltcp::wire::Ipv6ExtHeader::new_checked(payload).ok()?;
        protocol = extension.next_header();
        payload = payload.get((extension.header_len() as usize + 1) * 8..)?;
    }
    let (source_port, target_port, tcp, syn, l4_payload) = match protocol {
        IpProtocol::Tcp => {
            let packet = TcpPacket::new_checked(payload).ok()?;
            if !packet.syn() || packet.ack() {
                return None;
            }
            if !packet.verify_checksum(&source, &target) {
                return None;
            }
            (packet.src_port(), packet.dst_port(), true, true, &[][..])
        }
        IpProtocol::Udp => {
            let packet = UdpPacket::new_checked(payload).ok()?;
            if !packet.verify_checksum(&source, &target) {
                return None;
            }
            (
                packet.src_port(),
                packet.dst_port(),
                false,
                false,
                packet.payload(),
            )
        }
        _ => return None,
    };
    if source_port == 0 || target_port == 0 {
        return None;
    }
    Some((
        Flow {
            source: IpEndpoint::new(source, source_port),
            target: IpEndpoint::new(target, target_port),
            tcp,
        },
        syn,
        l4_payload,
    ))
}

/// How long a rejected UDP flow keeps being refused without routing it again.
const REFUSED_FOR: Duration = Duration::from_secs(10);

/// Tells the app its datagram was refused, as a host would for a closed port.
/// Dropping it silently left QUIC clients resending until their handshake
/// timed out (seconds) before they tried TCP; an ICMP error fails a connected
/// socket at once.
fn refuse(device: &PacketDevice, flow: &Flow) {
    if let Some(packet) = port_unreachable(flow)
        && let Err(mpsc::error::TrySendError::Full(pkt) | mpsc::error::TrySendError::Closed(pkt)) =
            device.outgoing.try_send(OutgoingPacket::tx(packet))
    {
        TX_POOL.put(pkt.bytes);
    }
}

/// Assembles a raw IPv4/IPv6 + UDP reply packet (from `flow.target` to
/// `flow.source`) into a pooled TX buffer with valid L3/L4 checksums.
fn build_udp_packet(flow: &Flow, payload: &[u8]) -> Option<Vec<u8>> {
    let udp_len = 8usize.checked_add(payload.len())?;
    if udp_len > u16::MAX as usize {
        return None;
    }
    match (flow.target.addr, flow.source.addr) {
        (IpAddress::Ipv4(src), IpAddress::Ipv4(dst)) => {
            let total_len = 20usize.checked_add(udp_len)?;
            if total_len > u16::MAX as usize {
                return None;
            }
            let mut buf = TX_POOL.take(total_len);
            write_ipv4_header(&mut buf[..20], src.octets(), dst.octets(), 17, udp_len);
            buf[20..22].copy_from_slice(&flow.target.port.to_be_bytes());
            buf[22..24].copy_from_slice(&flow.source.port.to_be_bytes());
            buf[24..26].copy_from_slice(&(udp_len as u16).to_be_bytes());
            buf[26..28].fill(0);
            buf[28..].copy_from_slice(payload);
            let pseudo =
                partial_sum(&src.octets()) + partial_sum(&dst.octets()) + 17u32 + (udp_len as u32);
            let mut sum = checksum(&buf[20..], pseudo);
            if sum == 0 {
                sum = 0xffff;
            }
            buf[26..28].copy_from_slice(&sum.to_be_bytes());
            Some(buf)
        }
        (IpAddress::Ipv6(src), IpAddress::Ipv6(dst)) => {
            let total_len = 40 + udp_len;
            let mut buf = TX_POOL.take(total_len);
            write_ipv6_header(&mut buf[..40], src.octets(), dst.octets(), 17, udp_len);
            buf[40..42].copy_from_slice(&flow.target.port.to_be_bytes());
            buf[42..44].copy_from_slice(&flow.source.port.to_be_bytes());
            buf[44..46].copy_from_slice(&(udp_len as u16).to_be_bytes());
            buf[46..48].fill(0);
            buf[48..].copy_from_slice(payload);
            let pseudo =
                partial_sum(&src.octets()) + partial_sum(&dst.octets()) + (udp_len as u32) + 17u32;
            let mut sum = checksum(&buf[40..], pseudo);
            if sum == 0 {
                sum = 0xffff;
            }
            buf[46..48].copy_from_slice(&sum.to_be_bytes());
            Some(buf)
        }
        _ => None,
    }
}

/// An ICMP / ICMPv6 "port unreachable" from the flow's target to the app,
/// quoting the IP and UDP headers of the refused datagram.
fn port_unreachable(flow: &Flow) -> Option<Vec<u8>> {
    match (flow.source.addr, flow.target.addr) {
        (IpAddress::Ipv4(app), IpAddress::Ipv4(remote)) => {
            // 20B outer IPv4 + 8B ICMPv4 + 20B quoted IPv4 + 8B quoted UDP = 56B
            let mut buf = TX_POOL.take(56);
            write_ipv4_header(&mut buf[0..20], remote.octets(), app.octets(), 1, 36);
            buf[20..28].copy_from_slice(&[3, 3, 0, 0, 0, 0, 0, 0]);
            write_ipv4_header(&mut buf[28..48], app.octets(), remote.octets(), 17, 8);
            buf[48..50].copy_from_slice(&flow.source.port.to_be_bytes());
            buf[50..52].copy_from_slice(&flow.target.port.to_be_bytes());
            buf[52..54].copy_from_slice(&8u16.to_be_bytes());
            buf[54..56].fill(0);
            let sum = checksum(&buf[20..56], 0);
            buf[22..24].copy_from_slice(&sum.to_be_bytes());
            Some(buf)
        }
        (IpAddress::Ipv6(app), IpAddress::Ipv6(remote)) => {
            // 40B outer IPv6 + 8B ICMPv6 + 40B quoted IPv6 + 8B quoted UDP = 96B
            let mut buf = TX_POOL.take(96);
            write_ipv6_header(&mut buf[0..40], remote.octets(), app.octets(), 58, 56);
            buf[40..48].copy_from_slice(&[1, 4, 0, 0, 0, 0, 0, 0]);
            write_ipv6_header(&mut buf[48..88], app.octets(), remote.octets(), 17, 8);
            buf[88..90].copy_from_slice(&flow.source.port.to_be_bytes());
            buf[90..92].copy_from_slice(&flow.target.port.to_be_bytes());
            buf[92..94].copy_from_slice(&8u16.to_be_bytes());
            buf[94..96].fill(0);
            let pseudo = partial_sum(&remote.octets()) + partial_sum(&app.octets()) + 56u32 + 58u32;
            let sum = checksum(&buf[40..96], pseudo);
            buf[42..44].copy_from_slice(&sum.to_be_bytes());
            Some(buf)
        }
        _ => None,
    }
}
pub(crate) fn write_ipv4_header(
    header: &mut [u8],
    source: [u8; 4],
    target: [u8; 4],
    protocol: u8,
    payload: usize,
) {
    header[..12].copy_from_slice(&[0x45, 0, 0, 0, 0, 0, 0, 0, 64, protocol, 0, 0]);
    header[2..4].copy_from_slice(&((20 + payload) as u16).to_be_bytes());
    header[12..16].copy_from_slice(&source);
    header[16..20].copy_from_slice(&target);
    let sum = checksum(&header[..20], 0);
    header[10..12].copy_from_slice(&sum.to_be_bytes());
}
pub(crate) fn write_ipv6_header(
    header: &mut [u8],
    source: [u8; 16],
    target: [u8; 16],
    next: u8,
    payload: usize,
) {
    header[0..4].copy_from_slice(&[0x60, 0, 0, 0]);
    header[4..6].copy_from_slice(&(payload as u16).to_be_bytes());
    header[6] = next;
    header[7] = 64;
    header[8..24].copy_from_slice(&source);
    header[24..40].copy_from_slice(&target);
}
#[cfg(test)]
fn ipv4_header(source: [u8; 4], target: [u8; 4], protocol: u8, payload: usize) -> Vec<u8> {
    let mut header = vec![0u8; 20];
    write_ipv4_header(&mut header, source, target, protocol, payload);
    header
}
pub(crate) fn partial_sum(data: &[u8]) -> u32 {
    data.chunks(2)
        .map(|pair| u16::from_be_bytes([pair[0], pair.get(1).copied().unwrap_or(0)]) as u32)
        .sum()
}
/// The Internet checksum of `data`, continuing a partial sum.
pub(crate) fn checksum(data: &[u8], initial: u32) -> u16 {
    let mut sum = initial + partial_sum(data);
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HijackProto {
    Any,
    Tcp,
    Udp,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HijackTarget {
    AnyPort(u16),
    Endpoint(IpEndpoint),
}
#[derive(Clone, Debug, Default)]
struct DnsHijack {
    rules: Vec<(HijackProto, HijackTarget)>,
}
impl DnsHijack {
    fn parse(entries: &[String]) -> Self {
        let mut rules = Vec::with_capacity(entries.len());
        for entry in entries {
            let (proto, rest) = if let Some(rest) = entry.strip_prefix("tcp://") {
                (HijackProto::Tcp, rest)
            } else if let Some(rest) = entry.strip_prefix("udp://") {
                (HijackProto::Udp, rest)
            } else {
                (HijackProto::Any, entry.as_str())
            };
            if let Some(port) = rest
                .strip_prefix("any:")
                .and_then(|p| p.parse::<u16>().ok())
            {
                rules.push((proto, HijackTarget::AnyPort(port)));
            } else if let Ok(addr) = rest.parse::<std::net::SocketAddr>() {
                rules.push((
                    proto,
                    HijackTarget::Endpoint(IpEndpoint::new(addr.ip().into(), addr.port())),
                ));
            }
        }
        Self { rules }
    }
    fn matches(&self, endpoint: IpEndpoint, tcp: bool) -> bool {
        self.rules.iter().any(|&(proto, target)| {
            let proto_ok = match proto {
                HijackProto::Any => true,
                HijackProto::Tcp => tcp,
                HijackProto::Udp => !tcp,
            };
            proto_ok
                && match target {
                    HijackTarget::AnyPort(port) => endpoint.port == port,
                    HijackTarget::Endpoint(rule_ep) => rule_ep == endpoint,
                }
        })
    }
}
async fn tcp_session<S>(core: Arc<Core>, flow: Flow, hijack: bool, mut stream: S) -> Result<()>
where
    S: clyntis_protocol::IoStream + crate::PeerReset + 'static,
{
    if hijack {
        let serve = async {
            for _ in 0..100 {
                let n = stream.read_u16().await?;
                let mut bytes = vec![0; n as usize];
                stream.read_exact(&mut bytes).await?;
                let response = core.resolver.answer(&bytes).await?;
                tracing::debug!(
                    request_bytes = bytes.len(),
                    response_bytes = response.len(),
                    "TUN DNS TCP query answered"
                );
                let len = u16::try_from(response.len())
                    .map_err(|_| anyhow::anyhow!("TUN DNS TCP reply too large"))?;
                stream.write_u16(len).await?;
                stream.write_all(&response).await?;
            }
            Ok(())
        };
        return tokio::time::timeout(Budget::for_config(&core.config).udp_idle, serve).await?;
    }
    let target = Target::new(flow.target.addr.to_string(), flow.target.port)?;
    let source = flow.source.to_string();
    if core.inspects(&target) {
        return core.inspect_tcp(stream, target, source).await;
    }
    if core.wants_sniff(&core.restore_target(&target)) {
        let (route, destination, prefix) = core.sniff_target(&mut stream, &target).await?;
        let (mut outbound, name) = core
            .dial_sniffed(&route, &destination, &target, &source)
            .await?;
        outbound.write_all(&prefix).await?;
        return core.relay_io(stream, route, outbound, name).await;
    }
    let (outbound, name) = core.dial_logged(&target, None, &source).await?;
    core.relay_io(stream, target, outbound, name).await
}
fn is_ipv4_mapped_ipv6(addr: IpAddress) -> bool {
    match addr {
        IpAddress::Ipv4(_) => false,
        IpAddress::Ipv6(ip) => ip.to_ipv4_mapped().is_some(),
    }
}

fn is_non_unicast_udp_target(addr: IpAddress) -> bool {
    match addr {
        IpAddress::Ipv4(ip) => ip.is_multicast() || ip.is_broadcast() || ip.is_unspecified(),
        IpAddress::Ipv6(ip) => ip.is_multicast() || ip.is_unspecified(),
    }
}

fn is_invalid_tun_flow(src: IpAddress, dst: IpAddress) -> bool {
    let invalid_src = match src {
        IpAddress::Ipv4(ip) => ip.is_multicast() || ip.is_broadcast(),
        IpAddress::Ipv6(ip) => ip.is_multicast(),
    };
    invalid_src
        || is_non_unicast_udp_target(dst)
        || is_ipv4_mapped_ipv6(src)
        || is_ipv4_mapped_ipv6(dst)
}

#[cfg(test)]
async fn udp_session(
    core: Arc<Core>,
    flow: Flow,
    generation: u64,
    input: mpsc::Receiver<Vec<u8>>,
    output: mpsc::Sender<Reply>,
    drops: Arc<Drops>,
) -> Result<()> {
    let hijack = DnsHijack::parse(&core.config.tun.dns_hijack).matches(flow.target, false);
    udp_session_with_hijack(core, flow, generation, hijack, None, input, output, drops).await
}
#[allow(clippy::too_many_arguments)]
async fn udp_session_with_hijack(
    core: Arc<Core>,
    flow: Flow,
    generation: u64,
    hijack: bool,
    initial: Option<Vec<u8>>,
    mut input: mpsc::Receiver<Vec<u8>>,
    output: mpsc::Sender<Reply>,
    drops: Arc<Drops>,
) -> Result<()> {
    let reply = |payload: Vec<u8>| {
        if output
            .try_send(Reply {
                flow,
                generation,
                payload,
                direct_key: None,
            })
            .is_err()
        {
            drops.reply_full.fetch_add(1, Ordering::Relaxed);
        }
    };
    if hijack {
        let budget = Budget::for_config(&core.config);
        let answer_one = |packet: Vec<u8>| {
            let core = core.clone();
            let drops = drops.clone();
            async move {
                let answer =
                    tokio::time::timeout(Duration::from_secs(10), core.resolver.answer(&packet))
                        .await;
                let request_bytes = packet.len();
                INGRESS_POOL.put(packet);
                match answer {
                    Ok(Ok(payload)) => {
                        tracing::debug!(
                            request_bytes,
                            response_bytes = payload.len(),
                            "TUN DNS UDP query answered"
                        );
                        reply(payload);
                    }
                    Ok(Err(error)) => {
                        tracing::debug!(%error, "TUN DNS UDP query failed");
                        drops.dns_failure(Some(&error));
                    }
                    Err(_) => {
                        tracing::debug!("TUN DNS UDP query timed out");
                        drops.dns_failure(None);
                    }
                }
            }
        };
        if let Some(first) = initial {
            answer_one(first).await;
        }
        while let Some(packet) = tokio::time::timeout(budget.dns_idle(), input.recv()).await? {
            answer_one(packet).await;
        }
        return Ok(());
    }
    let target = Target::new(flow.target.addr.to_string(), flow.target.port)?;
    let source = format!("tun:{}", flow.source);
    let session = match initial.as_deref() {
        Some(first) => {
            core.datagram_for_source_with_initial(&target, &source, first)
                .await
        }
        None => core.datagram_for_source(&target, &source).await,
    };
    let session = match session {
        Ok(session) => session,
        Err(error) => {
            if let Some(first) = initial {
                INGRESS_POOL.put(first);
            }
            return Err(error);
        }
    };
    let target = core.restore_target(&target);
    let mut initial_packets = VecDeque::new();
    if let Some(first) = initial {
        initial_packets.push_back(first);
    }
    run_udp_datagram_session(
        core,
        flow,
        generation,
        session,
        target,
        initial_packets,
        input,
        output,
        drops,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn udp_session_routed(
    core: Arc<Core>,
    flow: Flow,
    generation: u64,
    route: crate::UdpRoute,
    initial_packets: VecDeque<Vec<u8>>,
    input: mpsc::Receiver<Vec<u8>>,
    output: mpsc::Sender<Reply>,
    drops: Arc<Drops>,
) -> Result<()> {
    let source = format!("tun:{}", flow.source);
    let target = route.destination.clone();
    let session = match core.datagram_for_routed(route, Some(&source)).await {
        Ok(session) => session,
        Err(error) => {
            direct_udp::recycle_packets(initial_packets);
            return Err(error);
        }
    };
    run_udp_datagram_session(
        core,
        flow,
        generation,
        session,
        target,
        initial_packets,
        input,
        output,
        drops,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn run_udp_datagram_session(
    core: Arc<Core>,
    flow: Flow,
    generation: u64,
    session: Arc<dyn clyntis_protocol::Datagram>,
    target: Target,
    mut initial_packets: VecDeque<Vec<u8>>,
    mut input: mpsc::Receiver<Vec<u8>>,
    output: mpsc::Sender<Reply>,
    drops: Arc<Drops>,
) -> Result<()> {
    let reply = |payload: Vec<u8>| {
        if output
            .try_send(Reply {
                flow,
                generation,
                payload,
                direct_key: None,
            })
            .is_err()
        {
            drops.reply_full.fetch_add(1, Ordering::Relaxed);
        }
    };
    let budget = Budget::for_config(&core.config);
    let started = Instant::now();
    let last_active_ms = Arc::new(AtomicU64::new(0));
    let replied = Arc::new(AtomicBool::new(false));
    let touch = || {
        last_active_ms.store(started.elapsed().as_millis() as u64, Ordering::Release);
    };
    while let Some(first) = initial_packets.pop_front() {
        let res = session.send(&target, &first).await;
        INGRESS_POOL.put(first);
        if let Err(error) = res {
            direct_udp::recycle_packets(initial_packets);
            return Err(error);
        }
        touch();
    }
    // Keep each receive alive while sending: stream-based UDP decoders cannot
    // resume safely if a partially read frame is cancelled for every upload.
    let send = async {
        while let Some(packet) = input.recv().await {
            let res = session.send(&target, &packet).await;
            INGRESS_POOL.put(packet);
            res?;
            touch();
        }
        Ok::<(), anyhow::Error>(())
    };
    let recv = async {
        loop {
            let (_, payload) = session.recv().await?;
            replied.store(true, Ordering::Release);
            touch();
            reply(payload);
        }
        #[allow(unreachable_code)]
        Ok::<(), anyhow::Error>(())
    };
    let idle = async {
        loop {
            let limit = if replied.load(Ordering::Acquire) {
                budget.udp_replied_idle(flow.target.port)
            } else {
                budget.udp_unreplied_idle
            };
            let active_ms = last_active_ms.load(Ordering::Acquire);
            let quiet = started
                .elapsed()
                .saturating_sub(Duration::from_millis(active_ms));
            if quiet >= limit {
                return Ok::<(), anyhow::Error>(());
            }
            tokio::time::sleep(limit - quiet).await;
        }
    };
    tokio::select! {
        biased;
        _ = core.stop.cancelled() => Ok(()),
        result = send => result,
        result = recv => result,
        result = idle => result,
    }
}

/// Maps `tun.congestion-controller` onto smoltcp. Enabling the cubic/reno
/// features makes smoltcp default to Cubic, so "not configured" is set to None
/// explicitly to keep the previous behaviour.
fn congestion_control(name: Option<&str>) -> tcp::CongestionControl {
    match name {
        Some("cubic") => tcp::CongestionControl::Cubic,
        Some("reno") => tcp::CongestionControl::Reno,
        _ => tcp::CongestionControl::None,
    }
}

/// smoltcp emits at most one segment per socket per egress pass, so a single
/// poll per wakeup sends one or two segments per received packet. That only
/// keeps up while the host ACKs every segment; macOS ACKs every few segments,
/// which capped a download near 10 MB/s. Keep transmitting until the sockets
/// have nothing left to send or the device queue is full.
fn poll(
    iface: &mut Interface,
    now: NetInstant,
    device: &mut PacketDevice,
    sockets: &mut SocketSet<'_>,
) {
    iface.poll(now, device, sockets);
    for _ in 0..256 {
        if iface.poll_egress(now, device, sockets) == PollResult::None {
            break;
        }
    }
}

fn try_evict_global_udp(
    udp: &mut UdpTable,
    direct_udp: &mut direct_udp::DirectUdpTable,
    now: Instant,
) -> bool {
    match (
        udp.peek_global_victim(now),
        direct_udp.peek_global_victim(now),
    ) {
        (Some(u), Some(d)) => {
            if u <= d {
                udp.evict_global(now)
            } else {
                direct_udp.evict_global(now)
            }
        }
        (Some(_), None) => udp.evict_global(now),
        (None, Some(_)) => direct_udp.evict_global(now),
        (None, None) => false,
    }
}

#[allow(clippy::too_many_arguments)]
fn admit_routed_udp_session(
    core: &Arc<Core>,
    device: &PacketDevice,
    udp: &mut UdpTable,
    direct_udp: &mut direct_udp::DirectUdpTable,
    flow: Flow,
    route: crate::UdpRoute,
    packets: VecDeque<Vec<u8>>,
    shedding: bool,
    now: Instant,
    budget: Budget,
    replies: &mpsc::Sender<Reply>,
    drops: &Arc<Drops>,
    tasks: &mut JoinSet<TaskDone>,
) {
    if !shedding && !udp.flows.contains_key(&flow) {
        match udp.evict_per_source(flow.source, now) {
            Ok(true) => {
                drops.evicted.fetch_add(1, Ordering::Relaxed);
            }
            Ok(false) => {}
            Err(refusal) => {
                direct_udp::recycle_packets(packets);
                drops.refused(refusal);
                if udp.notice(flow, now) {
                    refuse(device, &flow);
                }
                return;
            }
        }
        let data_used = udp.data_sessions() + direct_udp.port_count();
        let total_used = udp.flows.len() + direct_udp.port_count();
        if (data_used >= udp.data_limit() || total_used >= udp.max_sessions())
            && try_evict_global_udp(udp, direct_udp, now)
        {
            drops.evicted.fetch_add(1, Ordering::Relaxed);
        }
    }
    match udp.admit_or_evict_with_extra(&flow, false, shedding, direct_udp.port_count(), now) {
        Ok(Admit::Existing) => {
            udp.touch_uplink(&flow, now);
            if let Some(session) = udp.flows.get(&flow) {
                for packet in packets {
                    match session.input.try_reserve() {
                        Ok(permit) => permit.send(packet),
                        Err(_) => {
                            INGRESS_POOL.put(packet);
                            drops.input_full.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
            } else {
                direct_udp::recycle_packets(packets);
            }
        }
        Ok(Admit::AdmitNew { evicted }) => {
            if evicted {
                drops.evicted.fetch_add(1, Ordering::Relaxed);
            }
            let (input, receiver) = mpsc::channel(budget.udp_queue);
            let core = core.clone();
            let replies = replies.clone();
            let drops = drops.clone();
            udp.insert(flow, false, now, input, |generation| {
                tasks.spawn(async move {
                    let result = udp_session_routed(
                        core, flow, generation, route, packets, receiver, replies, drops,
                    )
                    .await;
                    TaskDone::Session {
                        flow,
                        generation,
                        result,
                    }
                })
            });
        }
        Err(refusal) => {
            direct_udp::recycle_packets(packets);
            drops.refused(refusal);
            if udp.notice(flow, now) {
                refuse(device, &flow);
            }
        }
    }
}

#[inline]
fn clear_expired_backoff(backoff: &mut Option<Instant>, has_system_tcp: bool, now: Instant) {
    if !has_system_tcp || backoff.is_some_and(|until| now >= until) {
        *backoff = None;
    }
}

#[inline]
fn recycle_outgoing(io: &dyn PacketIo, from_rx: bool, buf: Vec<u8>) {
    if from_rx {
        io.recycle_recv_buffer(buf);
    } else {
        TX_POOL.put(buf);
    }
}

async fn send_one(io: &dyn PacketIo, packet: OutgoingPacket) -> Result<()> {
    let from_rx = packet.from_rx;
    match io.try_send_owned(packet.bytes)? {
        TrySendPacket::Sent(Some(buf)) => recycle_outgoing(io, from_rx, buf),
        TrySendPacket::Sent(None) => {}
        TrySendPacket::Full(bytes) => {
            if let Some(buf) =
                tokio::time::timeout(Duration::from_secs(5), io.send_owned(bytes)).await??
            {
                recycle_outgoing(io, from_rx, buf);
            }
        }
        TrySendPacket::Closed(buf) => {
            recycle_outgoing(io, from_rx, buf);
            anyhow::bail!("packet channel closed");
        }
    }
    Ok(())
}

async fn send_batch(
    io: &dyn PacketIo,
    batch: &mut Vec<(Option<Vec<u8>>, bool)>,
    raw_slots: &mut Vec<Option<Vec<u8>>>,
) -> Result<()> {
    raw_slots.clear();
    for (bytes, _) in batch.iter_mut() {
        raw_slots.push(bytes.take());
    }
    let result = tokio::time::timeout(Duration::from_secs(5), io.send_many_owned(raw_slots)).await;
    for (slot, (_, from_rx)) in raw_slots.drain(..).zip(batch.drain(..)) {
        if let Some(buf) = slot {
            recycle_outgoing(io, from_rx, buf);
        }
    }
    match result {
        Ok(inner) => inner,
        Err(elapsed) => Err(elapsed.into()),
    }
}

struct SmoltcpStack<'a> {
    iface: Interface,
    sockets: SocketSet<'a>,
}

impl<'a> SmoltcpStack<'a> {
    fn new(device: &mut PacketDevice, now: NetInstant, core: &Core) -> Self {
        let mut config = Config::new(HardwareAddress::Ip);
        config.random_seed = uuid::Uuid::new_v4().as_u128() as u64;
        let mut iface = Interface::new(config, device, now);
        let v4 = "198.18.0.1".parse().unwrap();
        let v6 = "fdfe:dcba:9876::1".parse().unwrap();
        iface.update_ip_addrs(|addresses| {
            addresses
                .push(IpCidr::new(IpAddress::Ipv4(v4), 32))
                .unwrap();
            addresses
                .push(IpCidr::new(IpAddress::Ipv6(v6), 128))
                .unwrap();
        });
        iface.routes_mut().add_default_ipv4_route(v4).unwrap();
        iface.routes_mut().add_default_ipv6_route(v6).unwrap();
        iface.set_any_ip(true);
        core.tun_smoltcp_initialized.store(true, Ordering::Relaxed);
        Self {
            iface,
            sockets: SocketSet::new(vec![]),
        }
    }
}

pub(crate) async fn run(core: Arc<Core>, io: Arc<dyn PacketIo>) -> Result<()> {
    let budget = Budget::for_config(&core.config);
    let want_system_tcp = matches!(core.config.tun.stack.as_str(), "mixed" | "system");
    let mut system_tcp = if want_system_tcp {
        if let Some(addrs) = io.system_tun_addrs() {
            let verify_return_path = addrs.verify_return_path;
            match crate::tcp_nat::SystemTcp::bind(addrs, core.config.ipv6, budget).await {
                Ok(sys) => {
                    core.tun_tcp_mode
                        .store(if verify_return_path { 4 } else { 5 }, Ordering::Relaxed);
                    tracing::info!(
                        stack = %core.config.tun.stack,
                        ipv4_port = sys.port_v4(),
                        ipv6_port = sys.port_v6(),
                        "TUN system TCP stack active"
                    );
                    Some(sys)
                }
                Err(error) => {
                    core.tun_tcp_mode.store(3, Ordering::Relaxed);
                    tracing::warn!(
                        %error,
                        stack = %core.config.tun.stack,
                        "cannot bind TUN system TCP listener; falling back to smoltcp stack"
                    );
                    None
                }
            }
        } else {
            core.tun_tcp_mode.store(2, Ordering::Relaxed);
            tracing::info!(
                stack = %core.config.tun.stack,
                "TUN packet device has no native TCP loopback; using userspace TCP"
            );
            None
        }
    } else {
        core.tun_tcp_mode.store(1, Ordering::Relaxed);
        None
    };
    let congestion = congestion_control(core.config.tun.congestion_controller.as_deref());
    if system_tcp.is_none()
        && let Some(name @ ("bbr" | "bbr3")) = core.config.tun.congestion_controller.as_deref()
    {
        tracing::warn!(
            controller = name,
            "TUN congestion controller is not available in the smoltcp stack; using none"
        );
    }
    ensure!(
        (1280..=9000).contains(&core.config.tun.mtu),
        "invalid TUN MTU"
    );
    let started = Instant::now();
    let now = || NetInstant::from_millis(started.elapsed().as_millis() as i64);
    let (transmit, mut outgoing) = mpsc::channel::<OutgoingPacket>(256);
    let writer_io = io.clone();
    let mtu = core.config.tun.mtu as usize;
    let mut writer = AbortOnDropHandle::new(tokio::spawn(async move {
        let mut ident = uuid::Uuid::new_v4().as_u128() as u32;
        let mut batch: Vec<(Option<Vec<u8>>, bool)> = Vec::with_capacity(32);
        let mut slots: Vec<Option<Vec<u8>>> = Vec::with_capacity(32);
        let push_packet =
            |packet: OutgoingPacket, batch: &mut Vec<(Option<Vec<u8>>, bool)>, ident: &mut u32| {
                if packet.bytes.len() <= mtu || packet.bytes.first().is_none_or(|b| b >> 4 != 6) {
                    batch.push((Some(packet.bytes), packet.from_rx));
                    return;
                }
                *ident = ident.wrapping_add(1);
                match ipv6::fragment(packet.bytes, mtu, *ident) {
                    Ok(frames) => {
                        for frame in frames {
                            batch.push((Some(frame), false));
                        }
                    }
                    Err(error) => {
                        tracing::debug!(%error, "dropping oversized or invalid TUN reply");
                    }
                }
            };
        while let Some(first) = outgoing.recv().await {
            batch.clear();
            push_packet(first, &mut batch, &mut ident);
            while batch.len() < 32 {
                match outgoing.try_recv() {
                    Ok(packet) => push_packet(packet, &mut batch, &mut ident),
                    Err(_) => break,
                }
            }
            if batch.len() == 1 {
                if let Some((Some(bytes), from_rx)) = batch.pop() {
                    send_one(&*writer_io, OutgoingPacket { bytes, from_rx }).await?;
                }
            } else if !batch.is_empty() {
                send_batch(&*writer_io, &mut batch, &mut slots).await?;
            }
        }
        Ok::<(), anyhow::Error>(())
    }));
    let mut device = PacketDevice {
        incoming: VecDeque::new(),
        outgoing: transmit,
        mtu: core.config.tun.mtu as usize,
    };
    let mut smoltcp: Option<SmoltcpStack<'_>> = None;
    let mut tcp_flows: HashMap<Flow, TcpFlow> = HashMap::new();
    let mut udp = UdpTable::new(budget.max_udp, budget.max_udp_per_source);
    let mut direct_udp = direct_udp::DirectUdpTable::new(budget.direct_max_dests);
    let mut pending_udp: HashMap<Flow, VecDeque<Vec<u8>>> = HashMap::new();
    let mut pending_sources: HashMap<IpEndpoint, usize> = HashMap::new();
    let drops = Arc::new(Drops::default());
    let mut drops_logged = ([0u64; 7], Instant::now());
    // TCP sessions that failed since the last summary, and the latest error.
    let mut tcp_failed = 0u64;
    // SYNs smoltcp answered with a reset because the flow table was full or
    // the memory guard was shedding; nothing else reports them.
    let mut tcp_refused = 0u64;
    let mut tcp_refused_memory = 0u64;
    let mut last_tcp_error: Option<String> = None;
    let mut failures_logged = [0u64; 2];
    let mut tasks: JoinSet<TaskDone> = JoinSet::new();
    let (replies, mut incoming_replies) = mpsc::channel::<Reply>(256);
    let wake = Arc::new(TcpWake::default());
    // The loop sleeps until smoltcp's next timer (retransmission, delayed
    // ACK, keepalive), housekeeping or an event: a packet, a queue change
    // of a TCP session, a UDP reply, a finished session or room in the TUN
    // writer's queue. A fixed 2 ms tick woke an idle machine 200 times a
    // second, and UDP replies waited for it.
    let sleep = tokio::time::sleep(Duration::ZERO);
    tokio::pin!(sleep);
    let room = device.outgoing.clone();
    let mut reply: Option<Reply> = None;
    let mut finished = None;
    let mut rx_batch: Vec<Vec<u8>> = Vec::with_capacity(32);
    let mut ipv6_dropped: u64 = 0;
    let mut fragments = ipv6::Reassembly::default();
    let mut v4_fragments = Ipv4UdpReassembly::default();
    let mut last_expiry = Instant::now();
    let mut pending_relief: Option<Instant> = None;
    // UDP flows the route rejected: their next datagrams get an ICMP error at
    // once instead of a new session (and log line) each.
    let mut refused: HashMap<Flow, Instant> = HashMap::new();
    let mut guard = Guard::new(budget);
    let dns_hijack = DnsHijack::parse(&core.config.tun.dns_hijack);
    let hosted = budget.max_tcp == Budget::HOSTED.max_tcp;
    let incoming_cap = if hosted { 64 } else { 256 };
    let mut retired: Vec<SocketHandle> = Vec::new();
    let mut accept_warned = crate::inbound::Throttle::new();
    let mut accept_backoff_until: Option<Instant> = None;
    let phase = |phase: Phase| core.packet_phase.store(phase as u32, Ordering::Relaxed);
    phase(Phase::Waiting);
    let mut turns = 0u64;
    loop {
        turns = turns.wrapping_add(1);
        core.packet_turns.store(turns, Ordering::Relaxed);
        phase(Phase::Waiting);
        clear_expired_backoff(
            &mut accept_backoff_until,
            system_tcp.is_some(),
            Instant::now(),
        );
        let mut tcp_active = !device.incoming.is_empty();
        tokio::select! {
            biased;
            _ = core.stop.cancelled() => break,
            result = &mut writer => { result??; break; },
            accepted_v4 = async {
                match system_tcp.as_ref().and_then(|s| s.listener_v4()) {
                    Some(listener) => listener.accept().await,
                    None => std::future::pending().await,
                }
            }, if system_tcp.as_ref().is_some_and(|s| s.listener_v4().is_some())
                && accept_backoff_until.is_none() =>
            {
                match accepted_v4 {
                    Ok((stream, peer)) => {
                        accept_backoff_until = None;
                        if let Some(sys) = system_tcp.as_mut()
                            && let Some((nat_port, generation, flow)) =
                                sys.accept_v4(&stream, peer, Instant::now())
                        {
                            core.tun_tcp_mode.store(sys.telemetry_mode(), Ordering::Relaxed);
                            core.tun_native_tcp_accepted.fetch_add(1, Ordering::Relaxed);
                            let core = core.clone();
                            let dns = dns_hijack.matches(flow.target, true);
                            let handle = tasks.spawn(async move {
                                let result = tcp_session(core, flow, dns, stream).await;
                                TaskDone::SystemTcp {
                                    ipv6: false,
                                    nat_port,
                                    generation,
                                    flow,
                                    result,
                                }
                            });
                            sys.attach_session_task(false, nat_port, generation, handle);
                        }
                    }
                    Err(error)
                        if matches!(
                            error.kind(),
                            io::ErrorKind::ConnectionAborted
                                | io::ErrorKind::ConnectionReset
                                | io::ErrorKind::Interrupted
                        ) =>
                    {
                        tracing::debug!(%error, "transient TUN system TCP accept error");
                    }
                    Err(error) => {
                        if accept_warned.ready() {
                            tracing::warn!(%error, "cannot accept TUN system TCP connection; listener keeps running");
                        } else {
                            tracing::debug!(%error, "cannot accept TUN system TCP connection");
                        }
                        accept_backoff_until = Some(Instant::now() + Duration::from_millis(100));
                    }
                }
            },
            accepted_v6 = async {
                match system_tcp.as_ref().and_then(|s| s.listener_v6()) {
                    Some(listener) => listener.accept().await,
                    None => std::future::pending().await,
                }
            }, if system_tcp.as_ref().is_some_and(|s| s.listener_v6().is_some())
                && accept_backoff_until.is_none() =>
            {
                match accepted_v6 {
                    Ok((stream, peer)) => {
                        accept_backoff_until = None;
                        if let Some(sys) = system_tcp.as_mut()
                            && let Some((nat_port, generation, flow)) =
                                sys.accept_v6(&stream, peer, Instant::now())
                        {
                            core.tun_tcp_mode.store(sys.telemetry_mode(), Ordering::Relaxed);
                            core.tun_native_tcp_accepted.fetch_add(1, Ordering::Relaxed);
                            let core = core.clone();
                            let dns = dns_hijack.matches(flow.target, true);
                            let handle = tasks.spawn(async move {
                                let result = tcp_session(core, flow, dns, stream).await;
                                TaskDone::SystemTcp {
                                    ipv6: true,
                                    nat_port,
                                    generation,
                                    flow,
                                    result,
                                }
                            });
                            sys.attach_session_task(true, nat_port, generation, handle);
                        }
                    }
                    Err(error)
                        if matches!(
                            error.kind(),
                            io::ErrorKind::ConnectionAborted
                                | io::ErrorKind::ConnectionReset
                                | io::ErrorKind::Interrupted
                        ) =>
                    {
                        tracing::debug!(%error, "transient TUN system TCP accept error");
                    }
                    Err(error) => {
                        if accept_warned.ready() {
                            tracing::warn!(%error, "cannot accept TUN system TCP connection; listener keeps running");
                        } else {
                            tracing::debug!(%error, "cannot accept TUN system TCP connection");
                        }
                        accept_backoff_until = Some(Instant::now() + Duration::from_millis(100));
                    }
                }
            },
            result = io.recv_many(
                &mut rx_batch,
                room.capacity().saturating_sub(device.incoming.len()).min(32),
                mtu,
            ), if device.incoming.len() < incoming_cap && room.capacity() > device.incoming.len() => {
                phase(Phase::Ingress);
                result?;
                for mut raw in rx_batch.drain(..) {
                    if raw.is_empty() {
                        io.recycle_recv_buffer(raw);
                        continue;
                    }
                    if !core.config.ipv6 && raw[0] >> 4 == 6 {
                        // Hosts should keep IPv6 out of the TUN when it is disabled;
                        // make a misrouted host visible instead of silently stalling.
                        ipv6_dropped += 1;
                        if ipv6_dropped == 1 {
                            tracing::warn!("TUN received IPv6 although ipv6 is disabled; dropping IPv6 packets");
                        } else if ipv6_dropped.is_multiple_of(1000) {
                            tracing::debug!(dropped = ipv6_dropped, "IPv6 packets dropped because ipv6 is disabled");
                        }
                        io.recycle_recv_buffer(raw);
                        continue;
                    }
                    match fragments.accept(&raw, Instant::now().into()) {
                        None => {
                            io.recycle_recv_buffer(raw);
                            continue;
                        }
                        Some(std::borrow::Cow::Owned(reassembled)) => {
                            io.recycle_recv_buffer(raw);
                            raw = reassembled;
                        }
                        Some(std::borrow::Cow::Borrowed(_)) => {}
                    }
                    match v4_fragments.accept(&raw, Instant::now().into()) {
                        None => {
                            io.recycle_recv_buffer(raw);
                            continue;
                        }
                        Some(std::borrow::Cow::Owned(reassembled)) => {
                            io.recycle_recv_buffer(raw);
                            raw = reassembled;
                        }
                        Some(std::borrow::Cow::Borrowed(_)) => {}
                    }
                    if let Some(sys) = system_tcp.as_mut() {
                        use crate::tcp_nat::PacketAction;
                        let at_capacity = sys.active_count() + tcp_flows.len() >= budget.max_tcp;
                        let action = sys.process_packet(
                            &mut raw,
                            guard.refuses_new_tcp() || at_capacity,
                            Instant::now(),
                        );
                        core.tun_tcp_mode.store(sys.telemetry_mode(), Ordering::Relaxed);
                        if sys.is_exhausted() {
                            system_tcp = None;
                        }
                        match action {
                            PacketAction::NewSynRewritten {
                                ipv6,
                                nat_port,
                                generation,
                            } => {
                                match device.outgoing.try_send(OutgoingPacket::forwarded(raw)) {
                                    Ok(()) => guard.admitted_tcp(),
                                    Err(
                                        mpsc::error::TrySendError::Full(pkt)
                                        | mpsc::error::TrySendError::Closed(pkt),
                                    ) => {
                                        io.recycle_recv_buffer(pkt.bytes);
                                        if let Some(sys) = system_tcp.as_mut() {
                                            sys.rollback_new_syn(ipv6, nat_port, generation);
                                        }
                                    }
                                }
                                continue;
                            }
                            PacketAction::ForwardRewritten => {
                                if let Err(
                                    mpsc::error::TrySendError::Full(pkt)
                                    | mpsc::error::TrySendError::Closed(pkt),
                                ) = device.outgoing.try_send(OutgoingPacket::forwarded(raw))
                                {
                                    io.recycle_recv_buffer(pkt.bytes);
                                }
                                continue;
                            }
                            PacketAction::RefusedSyn(rst) => {
                                tcp_refused += 1;
                                tcp_refused_memory += u64::from(guard.refuses_new_tcp());
                                if let Err(
                                    mpsc::error::TrySendError::Full(pkt)
                                    | mpsc::error::TrySendError::Closed(pkt),
                                ) = device.outgoing.try_send(OutgoingPacket::tx(rst))
                                {
                                    TX_POOL.put(pkt.bytes);
                                }
                                io.recycle_recv_buffer(raw);
                                continue;
                            }
                            PacketAction::SendControl(pkt) => {
                                if let Err(
                                    mpsc::error::TrySendError::Full(pkt)
                                    | mpsc::error::TrySendError::Closed(pkt),
                                ) = device.outgoing.try_send(OutgoingPacket::tx(pkt))
                                {
                                    TX_POOL.put(pkt.bytes);
                                }
                                io.recycle_recv_buffer(raw);
                                continue;
                            }
                            PacketAction::Drop => {
                                io.recycle_recv_buffer(raw);
                                continue;
                            }
                            PacketAction::PassThrough => {}
                        }
                    }
                    if crate::icmp::try_handle_echo_reply(&mut raw) {
                        if let Err(
                            mpsc::error::TrySendError::Full(pkt)
                            | mpsc::error::TrySendError::Closed(pkt),
                        ) = device.outgoing.try_send(OutgoingPacket::forwarded(raw))
                        {
                            io.recycle_recv_buffer(pkt.bytes);
                        }
                        continue;
                    }
                    let packet = &raw[..];
                let mut forward_to_smoltcp = false;
                if let Some((flow, syn, udp_payload)) = sniff_packet(packet) {
                    if !core.config.ipv6 && matches!(flow.target.addr, IpAddress::Ipv6(_)) {
                        io.recycle_recv_buffer(raw);
                        continue;
                    }
                    if is_invalid_tun_flow(flow.source.addr, flow.target.addr) {
                        io.recycle_recv_buffer(raw);
                        continue;
                    }
                    if !flow.tcp {
                        forward_to_smoltcp = false;
                        if refused
                            .get(&flow)
                            .is_some_and(|since| since.elapsed() < REFUSED_FOR)
                        {
                            refuse(&device, &flow);
                        } else {
                            let now_instant = Instant::now();
                            let dns = dns_hijack.matches(flow.target, false);
                            if dns {
                                match udp.admit_or_evict_with_extra(
                                    &flow,
                                    true,
                                    guard.refuses_new_udp(),
                                    direct_udp.port_count(),
                                    now_instant,
                                ) {
                                    Ok(Admit::Existing) => {
                                        udp.touch_uplink(&flow, now_instant);
                                        if let Some(session) = udp.flows.get(&flow) {
                                            match session.input.try_reserve() {
                                                Ok(permit) => {
                                                    permit.send(INGRESS_POOL.take_slice(udp_payload));
                                                }
                                                Err(_) => {
                                                    drops.input_full.fetch_add(1, Ordering::Relaxed);
                                                }
                                            }
                                        }
                                    }
                                    Ok(Admit::AdmitNew { evicted }) => {
                                        if evicted {
                                            drops.evicted.fetch_add(1, Ordering::Relaxed);
                                        }
                                        let (input, receiver) = mpsc::channel(budget.udp_queue);
                                        let core = core.clone();
                                        let replies = replies.clone();
                                        let drops = drops.clone();
                                        let initial = INGRESS_POOL.take_slice(udp_payload);
                                        udp.insert(flow, true, now_instant, input, |generation| {
                                            tasks.spawn(async move {
                                                let result = udp_session_with_hijack(
                                                    core,
                                                    flow,
                                                    generation,
                                                    true,
                                                    Some(initial),
                                                    receiver,
                                                    replies,
                                                    drops,
                                                )
                                                .await;
                                                TaskDone::Session {
                                                    flow,
                                                    generation,
                                                    result,
                                                }
                                            })
                                        });
                                    }
                                    Err(refusal) => {
                                        drops.refused(refusal);
                                        if udp.notice(flow, now_instant) {
                                            refuse(&device, &flow);
                                        }
                                    }
                                }
                            } else if udp.flows.contains_key(&flow) {
                                udp.touch_uplink(&flow, now_instant);
                                if let Some(session) = udp.flows.get(&flow) {
                                    match session.input.try_reserve() {
                                        Ok(permit) => {
                                            permit.send(INGRESS_POOL.take_slice(udp_payload));
                                        }
                                        Err(_) => {
                                            drops.input_full.fetch_add(1, Ordering::Relaxed);
                                        }
                                    }
                                }
                            } else if direct_udp.send_existing(
                                &flow,
                                udp_payload,
                                now_instant,
                                &drops,
                            ) {
                                // Handled via existing multiplexed per-source direct UDP port.
                            } else if let Some(queue) = pending_udp.get_mut(&flow) {
                                if queue.len() < budget.udp_queue {
                                    queue.push_back(INGRESS_POOL.take_slice(udp_payload));
                                } else {
                                    drops.input_full.fetch_add(1, Ordering::Relaxed);
                                }
                            } else if guard.refuses_new_udp() {
                                drops.refused(udp_table::Refusal::Memory);
                                if udp.notice(flow, now_instant) {
                                    refuse(&device, &flow);
                                }
                            } else {
                                let max_pending = budget.max_udp.max(128);
                                let source_known = direct_udp.has_source(flow.source)
                                    || pending_sources.contains_key(&flow.source);
                                let mut allowed = pending_udp.len() < max_pending;
                                if allowed && !source_known {
                                    let in_flight_new_sources = pending_sources
                                        .keys()
                                        .filter(|src| !direct_udp.has_source(**src))
                                        .count();
                                    let data_used = udp.data_sessions()
                                        + direct_udp.port_count()
                                        + in_flight_new_sources;
                                    let total_used = udp.flows.len()
                                        + direct_udp.port_count()
                                        + in_flight_new_sources;
                                    if data_used >= udp.data_limit()
                                        || total_used >= udp.max_sessions()
                                    {
                                        if try_evict_global_udp(
                                            &mut udp,
                                            &mut direct_udp,
                                            now_instant,
                                        ) {
                                            drops.evicted.fetch_add(1, Ordering::Relaxed);
                                        } else {
                                            allowed = false;
                                        }
                                    }
                                }
                                if !allowed {
                                    drops.refused(udp_table::Refusal::Sessions);
                                    if udp.notice(flow, now_instant) {
                                        refuse(&device, &flow);
                                    }
                                } else {
                                    let mut queue = VecDeque::with_capacity(4);
                                    queue.push_back(INGRESS_POOL.take_slice(udp_payload));
                                    pending_udp.insert(flow, queue);
                                    *pending_sources.entry(flow.source).or_insert(0) += 1;
                                    let sniff = (flow.target.port == 443)
                                        .then(|| udp_payload.to_vec());
                                    let core = core.clone();
                                    tasks.spawn(async move {
                                        let result =
                                            direct_udp::resolve_udp(core, flow, sniff).await;
                                        TaskDone::UdpRouted { flow, result }
                                    });
                                }
                            }
                        }
                    } else {
                        forward_to_smoltcp = true;
                        let admit_tcp = syn && !tcp_flows.contains_key(&flow);
                        let at_capacity = tcp_flows.len() + system_tcp.as_ref().map_or(0, |s| s.active_count()) >= budget.max_tcp;
                        if admit_tcp && (guard.refuses_new_tcp() || at_capacity) {
                            tcp_refused += 1;
                            tcp_refused_memory += u64::from(guard.refuses_new_tcp());
                        }
                        if admit_tcp && !guard.refuses_new_tcp() && !at_capacity {
                            guard.admitted_tcp();
                            core.tun_smoltcp_tcp_accepted.fetch_add(1, Ordering::Relaxed);
                            let mut socket = tcp::Socket::new(tcp::SocketBuffer::new(vec![0; budget.tcp_buffer]), tcp::SocketBuffer::new(vec![0; budget.tcp_buffer]));
                            socket.set_timeout(Some(NetDuration::from_secs(300)));
                            socket.set_keep_alive(Some(NetDuration::from_secs(30)));
                            socket.set_congestion_control(congestion);
                            // Upstream reads arrive a segment at a time (1448 bytes behind
                            // TCP timestamps), just under the TUN MSS. With Nagle each one
                            // waits for every byte in flight to be ACKed, and macOS ACKs
                            // only every few segments or on its delayed-ACK timer.
                            socket.set_nagle_enabled(false);
                            socket.listen(flow.target)?;
                            let stack = smoltcp
                                .get_or_insert_with(|| SmoltcpStack::new(&mut device, now(), &core));
                            let handle = stack.sockets.add(socket);
                            let (input, receiver) = mpsc::channel(budget.tcp_queue);
                            let (sender, output) = mpsc::channel(budget.tcp_queue);
                            let stream = ChannelStream { input: receiver, pending: None, output: Some(PollSender::new(sender)), wake: wake.clone() };
                            let core = core.clone();
                            let dns = dns_hijack.matches(flow.target, true);
                            let task = tasks.spawn(async move {
                                TaskDone::Session {
                                    flow,
                                    generation: 0,
                                    result: tcp_session(core, flow, dns, stream).await,
                                }
                            });
                            tcp_flows.insert(flow, TcpFlow { handle, input: Some(input), output, pending: None, eof: false, created: Instant::now(), closing_since: None, task });
                        }
                    }
                } else if is_tcp_ip_packet(packet) {
                    forward_to_smoltcp = true;
                }
                    if forward_to_smoltcp {
                        smoltcp.get_or_insert_with(|| SmoltcpStack::new(&mut device, now(), &core));
                        device.incoming.push_back(INGRESS_POOL.take_slice(packet));
                        tcp_active = true;
                    }
                    io.recycle_recv_buffer(raw);
                }
            },
            _ = wake.notified() => { tcp_active = true; },
            received = incoming_replies.recv(), if reply.is_none() => reply = received,
            result = tasks.join_next(), if !tasks.is_empty() && finished.is_none() => finished = result,
            // Replies smoltcp could not transmit wait for room in the queue.
            permit = room.reserve(), if room.capacity() == 0 => {
                drop(permit);
                tcp_active = true;
            },
            _ = &mut sleep => { tcp_active = true; },
        }
        phase(Phase::Maintenance);
        if last_expiry.elapsed() >= Duration::from_secs(1) {
            last_expiry = Instant::now();
            fragments.expire(last_expiry.into());
            v4_fragments.expire(last_expiry.into());
            udp.expire(last_expiry);
            if let Some(sys) = system_tcp.as_mut() {
                sys.expire(last_expiry);
            }
            refused.retain(|_, since| since.elapsed() < REFUSED_FOR);
            if drops_logged.1.elapsed() >= DROPS_LOG_EVERY {
                let now = drops.snapshot();
                if now != drops_logged.0 {
                    let [
                        memory,
                        sessions,
                        input_full,
                        reply_full,
                        xudp_inbox_full,
                        hysteria2_inbox_full,
                        evicted,
                    ] = now;
                    tracing::info!(
                        memory,
                        sessions,
                        evicted,
                        input_full,
                        reply_full,
                        xudp_inbox_full,
                        hysteria2_inbox_full,
                        udp_sessions = udp.flows.len() + direct_udp.destination_count(),
                        direct_udp_ports = direct_udp.port_count(),
                        "UDP datagrams refused or dropped since start"
                    );
                }
                drops_logged = (now, Instant::now());
                let dns = [
                    drops.dns_failed.load(Ordering::Relaxed),
                    drops.dns_timed_out.load(Ordering::Relaxed),
                ];
                if dns != failures_logged || tcp_failed != 0 || tcp_refused != 0 {
                    tracing::info!(
                        dns_failed = dns[0] - failures_logged[0],
                        dns_timed_out = dns[1] - failures_logged[1],
                        last_dns_error = drops.last_dns_error.lock().unwrap().take().as_deref(),
                        tcp_failed,
                        tcp_refused,
                        tcp_refused_memory,
                        tcp_refused_capacity = tcp_refused - tcp_refused_memory,
                        tcp_nat_pending = system_tcp.as_ref().map_or(0, |s| s.pending_handshakes()),
                        tcp_flows =
                            tcp_flows.len() + system_tcp.as_ref().map_or(0, |s| s.active_count()),
                        last_tcp_error = last_tcp_error.take().as_deref(),
                        "TUN DNS queries and TCP sessions failed in the last {}s",
                        DROPS_LOG_EVERY.as_secs()
                    );
                    failures_logged = dns;
                    tcp_failed = 0;
                    tcp_refused = 0;
                    tcp_refused_memory = 0;
                }
            }
        }
        if guard.due() {
            let was_shedding = guard.shedding;
            let closed = guard.check_footprint(
                &core,
                memory::footprint(),
                Instant::now(),
                memory::heap_stats,
                || Load {
                    tcp_flows: tcp_flows.len()
                        + system_tcp.as_ref().map_or(0, |s| s.active_count()),
                    udp_flows: udp.flows.len() + direct_udp.destination_count(),
                    udp_ports: direct_udp.port_count(),
                    queued_packets: device.incoming.len(),
                    tasks: tasks.len(),
                },
            );
            if !closed && guard.shedding && !was_shedding {
                let now_instant = Instant::now();
                let stale = udp.purge_stale(now_instant, Duration::from_secs(10))
                    + direct_udp.purge_stale(now_instant, Duration::from_secs(10));
                if stale > 0 {
                    drops.evicted.fetch_add(stale as u64, Ordering::Relaxed);
                    tracing::info!(stale_udp = stale, "memory high; purged stale UDP sessions");
                }
            }
            if closed {
                // Closing the tracked connections misses flows still dialing.
                let udp_sessions = udp.purge() + direct_udp.purge();
                for (_, packets) in pending_udp.drain() {
                    direct_udp::recycle_packets(packets);
                }
                pending_sources.clear();
                let mut tcp_count = tcp_flows.len();
                for (_, state) in tcp_flows.drain() {
                    state.task.abort();
                    if let Some(stack) = smoltcp.as_mut() {
                        stack.sockets.get_mut::<tcp::Socket>(state.handle).abort();
                        stack.sockets.remove(state.handle);
                    }
                }
                if let Some(sys) = system_tcp.as_mut() {
                    tcp_count += sys.clear_all();
                    smoltcp = None;
                }
                tcp_flows.shrink_to_fit();
                device.incoming = VecDeque::new();
                fragments = ipv6::Reassembly::default();
                v4_fragments = Ipv4UdpReassembly::default();
                reply = None;
                finished = None;
                tasks.abort_all();
                while tasks.try_join_next().is_some() {}
                TX_POOL.clear();
                INGRESS_POOL.clear();
                pending_relief = Some(Instant::now() + Duration::from_millis(150));
                tracing::warn!(
                    udp_sessions,
                    tcp_flows = tcp_count,
                    "memory critical; released the TUN's flows"
                );
            }
        }
        if pending_relief.is_some_and(|at| Instant::now() >= at) {
            pending_relief = None;
            while tasks.try_join_next().is_some() {}
            TX_POOL.clear();
            INGRESS_POOL.clear();
            let released = memory::relieve();
            if released >= MIB {
                tracing::info!(
                    released_kib = released / 1024,
                    "memory critical; deferred relief reclaimed free pages"
                );
            }
        }
        if tcp_active && let Some(stack) = smoltcp.as_mut() {
            phase(Phase::Smoltcp);
            poll(&mut stack.iface, now(), &mut device, &mut stack.sockets);
        }
        phase(Phase::Sessions);
        while let Some(result) = finished.take().or_else(|| tasks.try_join_next()) {
            match result {
                Ok(TaskDone::SystemTcp {
                    ipv6,
                    nat_port,
                    generation,
                    flow,
                    result,
                }) => {
                    if let Some(sys) = system_tcp.as_mut() {
                        sys.session_finished(ipv6, nat_port, generation, Instant::now());
                    }
                    if let Err(error) = result
                        && error.downcast_ref::<crate::Rejected>().is_none()
                        && error.downcast_ref::<crate::Cancelled>().is_none()
                    {
                        tracing::debug!(source = %flow.source, target = %flow.target, %error, "TUN TCP session failed");
                        tcp_failed += 1;
                        last_tcp_error = Some(format!("{}: {error:#}", flow.target));
                    }
                }
                Ok(TaskDone::Session {
                    flow,
                    generation,
                    result,
                }) => {
                    if flow.tcp {
                        tcp_active = true;
                        if let Err(error) = result {
                            if error.downcast_ref::<crate::Rejected>().is_none()
                                && error.downcast_ref::<crate::Cancelled>().is_none()
                            {
                                tracing::debug!(source = %flow.source, target = %flow.target, %error, "TUN TCP session failed");
                                tcp_failed += 1;
                                last_tcp_error = Some(format!("{}: {error:#}", flow.target));
                            }
                            if let Some(stack) = smoltcp.as_mut()
                                && let Some(state) = tcp_flows.get_mut(&flow)
                            {
                                stack.sockets.get_mut::<tcp::Socket>(state.handle).abort();
                            }
                        }
                    } else if udp.ended(&flow, generation)
                        && let Err(error) = result
                        && error.downcast_ref::<crate::Rejected>().is_some()
                    {
                        refused.insert(flow, Instant::now());
                        refuse(&device, &flow);
                    }
                }
                Ok(TaskDone::UdpRouted { flow, result }) => {
                    let Some(packets) = pending_udp.remove(&flow) else {
                        continue;
                    };
                    if let Some(count) = pending_sources.get_mut(&flow.source) {
                        if *count <= 1 {
                            pending_sources.remove(&flow.source);
                        } else {
                            *count -= 1;
                        }
                    }
                    let now_instant = Instant::now();
                    match result {
                        Err(error) => {
                            direct_udp::recycle_packets(packets);
                            if error.downcast_ref::<crate::Rejected>().is_some() {
                                refused.insert(flow, now_instant);
                                refuse(&device, &flow);
                            } else {
                                tracing::debug!(source = %flow.source, target = %flow.target, %error, "TUN UDP route failed");
                            }
                        }
                        Ok(direct_udp::ResolvedUdp::Direct { route, remote }) => {
                            if guard.refuses_new_udp() {
                                direct_udp::recycle_packets(packets);
                                drops.refused(udp_table::Refusal::Memory);
                                if udp.notice(flow, now_instant) {
                                    refuse(&device, &flow);
                                }
                            } else {
                                match direct_udp.try_reuse_port(
                                    flow,
                                    &route,
                                    remote,
                                    packets,
                                    now_instant,
                                    budget,
                                    &drops,
                                ) {
                                    direct_udp::ReuseResult::Reused => {}
                                    direct_udp::ReuseResult::NeedNewPort(packets) => {
                                        let data_used =
                                            udp.data_sessions() + direct_udp.port_count();
                                        let total_used = udp.flows.len() + direct_udp.port_count();
                                        let has_room = if data_used >= udp.data_limit()
                                            || total_used >= udp.max_sessions()
                                        {
                                            if try_evict_global_udp(
                                                &mut udp,
                                                &mut direct_udp,
                                                now_instant,
                                            ) {
                                                drops.evicted.fetch_add(1, Ordering::Relaxed);
                                                true
                                            } else {
                                                false
                                            }
                                        } else {
                                            true
                                        };
                                        if has_room {
                                            if let Err(error) = direct_udp.open_port(
                                                &core,
                                                flow,
                                                route,
                                                remote,
                                                packets,
                                                now_instant,
                                                budget,
                                                &replies,
                                                &drops,
                                                &mut tasks,
                                            ) {
                                                tracing::debug!(
                                                    source = %flow.source,
                                                    target = %flow.target,
                                                    %error,
                                                    "direct UDP port bind failed"
                                                );
                                            }
                                        } else {
                                            direct_udp::recycle_packets(packets);
                                            drops.refused(udp_table::Refusal::Sessions);
                                            if udp.notice(flow, now_instant) {
                                                refuse(&device, &flow);
                                            }
                                        }
                                    }
                                    direct_udp::ReuseResult::RemoteCollision(packets) => {
                                        admit_routed_udp_session(
                                            &core,
                                            &device,
                                            &mut udp,
                                            &mut direct_udp,
                                            flow,
                                            route,
                                            packets,
                                            guard.refuses_new_udp(),
                                            now_instant,
                                            budget,
                                            &replies,
                                            &drops,
                                            &mut tasks,
                                        );
                                    }
                                }
                            }
                        }
                        Ok(direct_udp::ResolvedUdp::Proxy { route }) => {
                            admit_routed_udp_session(
                                &core,
                                &device,
                                &mut udp,
                                &mut direct_udp,
                                flow,
                                route,
                                packets,
                                guard.refuses_new_udp(),
                                now_instant,
                                budget,
                                &replies,
                                &drops,
                                &mut tasks,
                            );
                        }
                    }
                }
                Ok(TaskDone::DirectPort {
                    key,
                    generation,
                    result,
                }) => {
                    direct_udp.port_ended(key, generation);
                    if let Err(error) = result {
                        tracing::debug!(source = %key.source, %error, "direct UDP port failed");
                    }
                }
                Err(_) => {
                    tcp_active = true;
                }
            }
        }
        let wake_pending = wake.take_pending();
        let overdue = !tcp_flows.is_empty()
            && smoltcp
                .as_mut()
                .is_some_and(|s| s.iface.poll_delay(now(), &s.sockets) == Some(NetDuration::ZERO));
        tcp_active |= should_poll_tcp(
            sleep.is_elapsed(),
            !tcp_flows.is_empty(),
            wake_pending,
            overdue,
        );
        if tcp_active
            && !tcp_flows.is_empty()
            && let Some(stack) = smoltcp.as_mut()
        {
            retired.clear();
            let tcp_pressure =
                hosted && (tcp_flows.len() >= budget.max_tcp * 3 / 4 || guard.shedding);
            tcp_flows.retain(|_, state| {
                let socket = stack.sockets.get_mut::<tcp::Socket>(state.handle);
                // Keepalive ACKs count as liveness in smoltcp. Do not impose a
                // separate application-data deadline on an established stream.
                if matches!(socket.state(), tcp::State::Listen | tcp::State::SynReceived)
                    && state.created.elapsed() > Duration::from_secs(30)
                {
                    socket.abort();
                }
                if hosted {
                    if matches!(
                        socket.state(),
                        tcp::State::Closing
                            | tcp::State::TimeWait
                            | tcp::State::LastAck
                            | tcp::State::Closed
                    ) && let Some((bytes, _)) = state.pending.take()
                    {
                        INGRESS_POOL.put(bytes);
                    }
                    if matches!(
                        socket.state(),
                        tcp::State::TimeWait | tcp::State::Closing | tcp::State::LastAck
                    ) {
                        let since = *state.closing_since.get_or_insert_with(Instant::now);
                        let expired = if socket.state() == tcp::State::TimeWait {
                            tcp_pressure || since.elapsed() >= Duration::from_secs(3)
                        } else {
                            (tcp_pressure && since.elapsed() >= Duration::from_secs(3))
                                || since.elapsed() >= Duration::from_secs(15)
                        };
                        if expired {
                            socket.abort();
                        }
                    }
                }
                while socket.can_recv() {
                    let Some(input) = &state.input else {
                        socket.abort();
                        break;
                    };
                    let Ok(permit) = input.try_reserve() else {
                        if input.is_closed() {
                            socket.abort();
                        }
                        break;
                    };
                    let _ = socket.recv(|bytes| {
                        let n = bytes.len().min(CHUNK);
                        permit.send(INGRESS_POOL.take_slice(&bytes[..n]));
                        (n, ())
                    });
                }
                if !socket.may_recv()
                    && !matches!(socket.state(), tcp::State::Listen | tcp::State::SynReceived)
                {
                    state.input.take();
                }
                while socket.can_send() {
                    if state.pending.is_none() && !state.eof {
                        match state.output.try_recv() {
                            Ok(bytes) => state.pending = Some((bytes, 0)),
                            Err(mpsc::error::TryRecvError::Disconnected) => {
                                state.eof = true;
                            }
                            Err(mpsc::error::TryRecvError::Empty) => break,
                        }
                    }
                    let Some((bytes, offset)) = state.pending.as_mut() else {
                        if state.eof {
                            socket.close();
                        }
                        break;
                    };
                    let n = socket.send_slice(&bytes[*offset..]).unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    *offset += n;
                    if *offset == bytes.len()
                        && let Some((bytes, _)) = state.pending.take()
                    {
                        INGRESS_POOL.put(bytes);
                    }
                }
                if !socket.is_open() {
                    state.task.abort();
                    retired.push(state.handle);
                    false
                } else {
                    true
                }
            });
            for handle in retired.drain(..) {
                stack.sockets.remove(handle);
            }
        }
        phase(Phase::Replies);
        'replies: for _ in 0..256 {
            let Some(next) = reply.take().or_else(|| incoming_replies.try_recv().ok()) else {
                break;
            };
            let superseded = match next.direct_key {
                Some(key) => direct_udp.superseded(key, next.generation),
                None => udp.superseded(&next.flow, next.generation),
            };
            if superseded {
                continue;
            }
            let Ok(permit) = device.outgoing.clone().try_reserve_owned() else {
                // Retried once room frees (see `room` below).
                reply = Some(next);
                break 'replies;
            };
            let now_instant = Instant::now();
            match next.direct_key {
                Some(key) => direct_udp.touch_reply(key, next.generation, now_instant),
                None => udp.touch_reply(&next.flow, next.generation, now_instant),
            }
            if let Some(pkt) = build_udp_packet(&next.flow, &next.payload) {
                let _ = permit.send(OutgoingPacket::tx(pkt));
            }
        }
        if tcp_active && let Some(stack) = smoltcp.as_mut() {
            phase(Phase::Smoltcp);
            poll(&mut stack.iface, now(), &mut device, &mut stack.sockets);
        }
        let mut delay = smoltcp
            .as_mut()
            .and_then(|s| s.iface.poll_delay(now(), &s.sockets))
            .map_or(IDLE_WAKE, |delay| {
                Duration::from_micros(delay.total_micros())
            })
            .min(IDLE_WAKE.saturating_sub(last_expiry.elapsed()));
        clear_expired_backoff(
            &mut accept_backoff_until,
            system_tcp.is_some(),
            Instant::now(),
        );
        if let Some(until) = accept_backoff_until {
            delay = delay.min(until.saturating_duration_since(Instant::now()));
        }
        if !device.incoming.is_empty() {
            delay = Duration::ZERO;
        } else if room.capacity() == 0 {
            // smoltcp has segments to send but the writer's queue is full:
            // its room wakes the loop; spinning on a zero delay would not.
            delay = IDLE_WAKE.saturating_sub(last_expiry.elapsed());
        } else if reply.is_some() {
            // A reply left over while the writer has room: go on at once.
            delay = Duration::ZERO;
        }
        let mut deadline = Instant::now() + delay;
        if let Some(due) = guard.next_due() {
            deadline = deadline.min(due);
        }
        if let Some(relief_due) = pending_relief {
            deadline = deadline.min(relief_due);
        }
        // Re-arming the timer on every pass cost a busy loop ~8% of its
        // throughput; an earlier wake than needed is only an extra pass.
        if sleep.is_elapsed() || deadline < sleep.deadline() {
            sleep.as_mut().reset(deadline);
        }
    }
    tasks.abort_all();
    let _ = tokio::time::timeout(Duration::from_millis(500), async {
        while tasks.join_next().await.is_some() {}
    })
    .await;
    Ok(())
}

#[cfg(test)]
#[path = "packet_tests.rs"]
mod tests;

#[cfg(test)]
mod congestion_tests {
    use super::*;

    #[test]
    fn congestion_controller_names_map_to_smoltcp() {
        assert_eq!(
            congestion_control(Some("cubic")),
            tcp::CongestionControl::Cubic
        );
        assert_eq!(
            congestion_control(Some("reno")),
            tcp::CongestionControl::Reno
        );
        // Not configured keeps the pre-feature behaviour; bbr has no smoltcp port.
        for name in [None, Some("bbr"), Some("bbr3")] {
            assert_eq!(congestion_control(name), tcp::CongestionControl::None);
        }
        let mut socket = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0; 64]),
            tcp::SocketBuffer::new(vec![0; 64]),
        );
        socket.set_congestion_control(congestion_control(Some("reno")));
        assert_eq!(socket.congestion_control(), tcp::CongestionControl::Reno);
    }
}

#[cfg(test)]
mod guard_tests {
    use super::*;

    /// Readings are injected: the decisions do not depend on the test
    /// process's own footprint.
    #[test]
    fn refusing_recovers_with_margin_and_closing_cools_down() {
        let budget = Budget::HOSTED;
        let mut guard = Guard::new(budget);
        let start = Instant::now();
        let at = |ms: u64| start + Duration::from_millis(ms);
        let calm = Decision {
            shedding: None,
            close: false,
        };
        assert_eq!(guard.decide(budget.trace_above, at(0)), calm);
        assert_eq!(
            guard.decide(budget.shed_above, at(250)),
            Decision {
                shedding: Some(true),
                close: false
            }
        );
        // Just under the line is not recovery yet.
        assert_eq!(guard.decide(budget.shed_above - MIB, at(500)), calm);
        assert!(guard.shedding);
        assert_eq!(
            guard
                .decide(budget.shed_above - RECOVER_MARGIN - 1, at(750))
                .shedding,
            Some(false)
        );
        // Critical: close once, keep refusing through the cooldown even if the
        // footprint drops at once, then recover.
        assert_eq!(
            guard.decide(budget.close_above, at(1000)),
            Decision {
                shedding: Some(true),
                close: true
            }
        );
        assert_eq!(
            guard.decide(budget.close_above, at(1250)),
            calm,
            "closed twice"
        );
        assert_eq!(
            guard.decide(0, at(2000)),
            calm,
            "recovered inside the cooldown"
        );
        assert_eq!(
            guard.decide(0, at(1000) + CLOSE_COOLDOWN).shedding,
            Some(false)
        );
        assert_eq!(
            guard.counts,
            GuardCounts {
                refusing: 2,
                recovered: 2,
                closed: 1
            }
        );
        // Still critical after five seconds: close again.
        assert!(guard.decide(budget.close_above, at(6000)).close);
    }

    #[test]
    fn shedding_triggers_and_retries_cache_and_heap_relief() {
        let dir = std::env::temp_dir().join(format!("clyntis-guard-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let config = clyntis_config::Config {
            directory: dir.clone(),
            internal_host_packet_io: true,
            ..Default::default()
        };
        let core = crate::Core::new(config, Arc::new(clyntis_platform::DefaultHooks)).unwrap();
        let target = clyntis_protocol::Target::new("ads.test", 443).unwrap();
        let tracker =
            crate::traffic::Tracker::new(core.clone(), target, "DIRECT".into(), "tcp").unwrap();
        let seed_body = || {
            let mut body = crate::requests::Body::default();
            body.push(b"payload-bytes", 1024);
            core.requests.exchange(
                &tracker.state,
                1,
                crate::requests::HttpSummary::default(),
                crate::requests::HttpDetail {
                    response_body: body,
                    ..Default::default()
                },
            );
        };
        let empty_load = || Load {
            tcp_flows: 0,
            udp_flows: 0,
            udp_ports: 0,
            queued_packets: 0,
            tasks: 0,
        };
        let budget = Budget::HOSTED;
        let mut guard = Guard::new(budget);
        let t0 = Instant::now();
        let usage = |footprint| {
            Some(memory::Usage {
                footprint,
                heap_used: footprint,
                heap_reserved: footprint,
            })
        };

        // Pause inspection and reclaim memory while ordinary flows still run.
        seed_body();
        core.resolver.seed_test_cache_entry();
        assert_eq!(core.resolver.cache_entry_count(), 1);
        assert!(!guard.check_at(&core, usage(INSPECTION_PAUSE_ABOVE), t0, empty_load));
        assert!(core.mitm.memory_limited());
        assert!(!guard.shedding);
        assert!(!tracker.cancel().is_cancelled());
        let id1 = core.requests.list(0, 10).0[0].id;
        assert_eq!(
            core.requests.detail(id1).unwrap()["responseBody"]["text"],
            ""
        );
        assert_eq!(core.resolver.cache_entry_count(), 1);

        // Before RELIEF_EVERY, ongoing shedding skips redundant cache wipes.
        seed_body();
        assert!(!guard.check_at(
            &core,
            usage(INSPECTION_PAUSE_ABOVE),
            t0 + Duration::from_secs(1),
            empty_load
        ));
        let id2 = core.requests.list(id1, 10).0[0].id;
        assert_eq!(
            core.requests.detail(id2).unwrap()["responseBody"]["text"],
            "payload-bytes"
        );
        assert_eq!(core.resolver.cache_entry_count(), 1);

        // At RELIEF_EVERY, lightweight relief runs again without wiping DNS cache.
        assert!(!guard.check_at(
            &core,
            usage(INSPECTION_PAUSE_ABOVE),
            t0 + RELIEF_EVERY,
            empty_load
        ));
        assert_eq!(
            core.requests.detail(id2).unwrap()["responseBody"]["text"],
            ""
        );
        assert_eq!(core.resolver.cache_entry_count(), 1);

        // A single low reading does not resume inspection.
        let recovered = INSPECTION_PAUSE_ABOVE - RECOVER_MARGIN - 1;
        assert!(!guard.check_at(
            &core,
            usage(recovered),
            t0 + Duration::from_secs(3),
            empty_load
        ));
        assert!(core.mitm.memory_limited());
        assert_eq!(core.resolver.cache_entry_count(), 1);
        assert!(!guard.check_at(
            &core,
            usage(recovered),
            t0 + Duration::from_secs(3) + INSPECTION_RECOVERY,
            empty_load
        ));
        assert!(!core.mitm.memory_limited());
        assert!(!guard.shedding);
        assert!(guard.relieved.is_none());
        assert_eq!(core.resolver.cache_entry_count(), 1);

        // Rising from inspection pause to budget.shed_above runs full relief
        // immediately (shrinking DNS cache cap to 256 KiB without wiping hot
        // entries), and periodic relief keeps doing so while shedding stays active.
        let t_pause = t0 + Duration::from_secs(7);
        assert!(!guard.check_at(&core, usage(INSPECTION_PAUSE_ABOVE), t_pause, empty_load));
        assert_eq!(core.resolver.cache_entry_count(), 1);

        let t_shed = t_pause + GUARD_EVERY;
        seed_body();
        assert!(!guard.check_at(&core, usage(budget.shed_above), t_shed, empty_load));
        assert!(guard.shedding);
        assert!(core.mitm.memory_limited());
        let id3 = core.requests.list(id2, 10).0[0].id;
        assert_eq!(
            core.requests.detail(id3).unwrap()["responseBody"]["text"],
            ""
        );
        assert_eq!(core.resolver.cache_entry_count(), 1);

        seed_body();
        assert!(!guard.check_at(
            &core,
            usage(budget.shed_above),
            t_shed + Duration::from_secs(1),
            empty_load
        ));
        let id4 = core.requests.list(id3, 10).0[0].id;
        assert_eq!(
            core.requests.detail(id4).unwrap()["responseBody"]["text"],
            "payload-bytes"
        );
        assert!(!guard.check_at(
            &core,
            usage(budget.shed_above),
            t_shed + RELIEF_EVERY,
            empty_load
        ));
        assert_eq!(
            core.requests.detail(id4).unwrap()["responseBody"]["text"],
            ""
        );
        assert_eq!(core.resolver.cache_entry_count(), 1);

        // Recovering out of shedding while inspection stays paused uses
        // lightweight relief and preserves DNS cache until inspection resumes.
        core.resolver.seed_test_cache_entry();
        let t_recover = t_shed + Duration::from_secs(3);
        assert!(!guard.check_at(&core, usage(recovered), t_recover, empty_load));
        assert!(!guard.shedding);
        assert!(core.mitm.memory_limited());
        assert_eq!(core.resolver.cache_entry_count(), 1);
        assert!(!guard.check_at(
            &core,
            usage(recovered),
            t_recover + INSPECTION_RECOVERY,
            empty_load
        ));
        assert!(!core.mitm.memory_limited());
        assert!(guard.relieved.is_none());
        assert_eq!(core.resolver.cache_entry_count(), 1);

        // Like on the device, a footprint above the regular recovery
        // threshold can persist even after all sessions have drained.
        let t1 = t0 + Duration::from_secs(20);
        assert!(guard.check_at(&core, usage(budget.close_above), t1, empty_load));
        assert_eq!(core.resolver.cache_entry_count(), 1);
        assert!(guard.refuses_new_tcp());
        assert!(guard.refuses_new_udp());
        let plateau = budget.close_above - 2 * MIB;
        assert!(!guard.check_at(
            &core,
            usage(plateau),
            t1 + CLOSE_COOLDOWN - GUARD_EVERY,
            empty_load,
        ));
        assert!(guard.refuses_new_tcp());
        assert!(guard.refuses_new_udp());
        assert!(!guard.check_at(&core, usage(plateau), t1 + CLOSE_COOLDOWN, empty_load));
        assert!(core.mitm.memory_limited());
        for _ in 0..RECONNECTS_PER_SAMPLE {
            assert!(!guard.refuses_new_tcp());
            assert!(guard.refuses_new_udp());
            guard.admitted_tcp();
        }
        guard.admitted_tcp();
        assert!(guard.refuses_new_tcp());
        assert!(guard.refuses_new_udp());
        assert!(!guard.check_at(
            &core,
            usage(plateau),
            t1 + CLOSE_COOLDOWN + GUARD_EVERY,
            empty_load,
        ));
        assert!(!guard.refuses_new_tcp());
        assert!(guard.refuses_new_udp());
        assert!(!guard.check_at(
            &core,
            usage(budget.close_above - MIB),
            t1 + CLOSE_COOLDOWN + 2 * GUARD_EVERY,
            empty_load,
        ));
        assert!(guard.refuses_new_tcp());
        assert!(guard.refuses_new_udp());

        drop(tracker);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn shedding_always_refuses_udp_while_reserving_reconnect_slots_for_tcp() {
        let dir = std::env::temp_dir().join(format!("clyntis-guard-udp-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let config = clyntis_config::Config {
            directory: dir.clone(),
            internal_host_packet_io: true,
            ..Default::default()
        };
        let core = crate::Core::new(config, Arc::new(clyntis_platform::DefaultHooks)).unwrap();
        let empty_load = || Load {
            tcp_flows: 0,
            udp_flows: 0,
            udp_ports: 0,
            queued_packets: 0,
            tasks: 0,
        };
        let usage = |footprint| {
            Some(memory::Usage {
                footprint,
                heap_used: footprint,
                heap_reserved: footprint,
            })
        };
        let budget = Budget::HOSTED;
        let mut guard = Guard::new(budget);
        let t0 = Instant::now();

        assert!(!guard.refuses_new_tcp());
        assert!(!guard.refuses_new_udp());

        // Enter shedding with headroom below close_above - 1 MiB so reconnect_slots refills.
        assert!(!guard.check_at(&core, usage(budget.shed_above), t0, empty_load));
        assert!(guard.shedding);
        assert_eq!(guard.reconnect_slots, RECONNECTS_PER_SAMPLE);
        // Non-DNS UDP is always refused while shedding, even with reconnect_slots > 0.
        assert!(guard.refuses_new_udp());
        // TCP gets exclusively up to RECONNECTS_PER_SAMPLE admissions per sample.
        for _ in 0..RECONNECTS_PER_SAMPLE {
            assert!(!guard.refuses_new_tcp());
            assert!(guard.refuses_new_udp());
            guard.admitted_tcp();
        }
        assert!(guard.refuses_new_tcp());
        assert!(guard.refuses_new_udp());

        // Recovering below shed_above - RECOVER_MARGIN allows both TCP and UDP again.
        assert!(!guard.check_at(
            &core,
            usage(budget.shed_above - RECOVER_MARGIN - 1),
            t0 + GUARD_EVERY,
            empty_load,
        ));
        assert!(!guard.shedding);
        assert!(!guard.refuses_new_tcp());
        assert!(!guard.refuses_new_udp());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn check_footprint_skips_heap_stats_below_trace_threshold() {
        let dir = std::env::temp_dir().join(format!("meta-guard-heap-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut config = clyntis_config::Config::parse(
            b"proxies:\n  - {name: P, type: vless, server: 1.2.3.4, port: 443, uuid: 11111111-1111-1111-1111-111111111111}\nrules:\n  - MATCH,DIRECT\n",
        )
        .unwrap();
        config.directory = dir.clone();
        let core = crate::Core::new(config, Arc::new(clyntis_platform::DefaultHooks)).unwrap();
        let empty_load = || Load {
            tcp_flows: 0,
            udp_flows: 0,
            udp_ports: 0,
            queued_packets: 0,
            tasks: 0,
        };
        let budget = Budget::HOSTED;
        let mut guard = Guard::new(budget);
        let t0 = Instant::now();
        let mut heap_calls = 0usize;

        assert!(!guard.check_footprint(
            &core,
            Some(14 * MIB),
            t0,
            || {
                heap_calls += 1;
                (0, 0)
            },
            empty_load,
        ));
        assert_eq!(
            heap_calls, 0,
            "heap stats must not be sampled below trace_above"
        );

        assert!(!guard.check_footprint(
            &core,
            Some(budget.trace_above),
            t0 + Duration::from_secs(2),
            || {
                heap_calls += 1;
                (budget.trace_above, budget.trace_above)
            },
            empty_load,
        ));
        assert_eq!(
            heap_calls, 1,
            "heap stats should be sampled when logging memory load"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod budget_tests {
    use super::*;

    #[test]
    fn hosted_tunnels_use_the_compact_budget() {
        let mut config = clyntis_config::Config::default();
        assert_eq!(Budget::for_config(&config), Budget::DESKTOP);
        config.internal_host_packet_io = true;
        let hosted = Budget::for_config(&config);
        assert_eq!(hosted, Budget::HOSTED);
        // Worst case for TUN buffers stays well inside the 50 MiB extension limit.
        let worst = hosted.max_tcp * (2 * hosted.tcp_buffer + 2 * hosted.tcp_queue * CHUNK)
            + hosted.max_ports * 2 * hosted.udp_buffer;
        assert!(worst <= 20 * 1024 * 1024, "{worst}");
        // The memory guard acts in order, before the kill at 50 MiB; desktops have none.
        assert!(hosted.trace_above < hosted.shed_above && hosted.shed_above < hosted.close_above);
        assert!(hosted.close_above < 50 * MIB && Budget::DESKTOP.trace_above == 0);
        // Hijacked DNS flows end quickly in both modes.
        assert_eq!(hosted.dns_idle(), Duration::from_secs(15));
        assert_eq!(Budget::DESKTOP.dns_idle(), Duration::from_secs(15));
        // Hosted tunnels expire QUIC/443 faster than non-443 UDP; desktop keeps 120s.
        assert_eq!(hosted.udp_replied_idle(443), Duration::from_secs(30));
        assert_eq!(hosted.udp_replied_idle(5004), Duration::from_secs(60));
        assert_eq!(
            Budget::DESKTOP.udp_replied_idle(443),
            Duration::from_secs(120)
        );
    }

    #[test]
    fn dns_hijack_preparsed_matches_rules() {
        let rules = DnsHijack::parse(&[
            "any:53".into(),
            "tcp://8.8.8.8:853".into(),
            "udp://[2001:4860:4860::8888]:5353".into(),
        ]);
        let v4_53 = IpEndpoint::new("1.1.1.1".parse().unwrap(), 53);
        let v4_853 = IpEndpoint::new("8.8.8.8".parse().unwrap(), 853);
        let v6_5353 = IpEndpoint::new("2001:4860:4860::8888".parse().unwrap(), 5353);
        assert!(rules.matches(v4_53, false));
        assert!(rules.matches(v4_53, true));
        assert!(rules.matches(v4_853, true));
        assert!(!rules.matches(v4_853, false));
        assert!(rules.matches(v6_5353, false));
        assert!(!rules.matches(v6_5353, true));
        assert!(!rules.matches(IpEndpoint::new("1.1.1.1".parse().unwrap(), 443), true));
    }

    #[test]
    fn packet_device_receive_succeeds_when_outgoing_full() {
        let (tx, _rx) = mpsc::channel(1);
        tx.try_send(OutgoingPacket::tx(vec![1, 2, 3])).unwrap();
        let mut device = PacketDevice {
            incoming: VecDeque::from([vec![4, 5, 6]]),
            outgoing: tx,
            mtu: 1500,
        };
        assert!(device.transmit(NetInstant::ZERO).is_none());
        let (rx_token, tx_token) = device
            .receive(NetInstant::ZERO)
            .expect("receive must not block on full outgoing queue");
        assert_eq!(rx_token.consume(|b| b.to_vec()), vec![4, 5, 6]);
        tx_token.consume(4, |buf| buf.copy_from_slice(&[9, 8, 7, 6]));
        assert!(device.incoming.is_empty());
    }

    #[test]
    fn sniff_skips_non_syn_tcp_packets() {
        let mut pkt = ipv4_header([10, 0, 0, 2], [1, 1, 1, 1], 6, 20);
        // Minimal 20-byte TCP ACK header with intentionally bogus checksum.
        let mut tcp = [0u8; 20];
        tcp[0..2].copy_from_slice(&12345u16.to_be_bytes());
        tcp[2..4].copy_from_slice(&443u16.to_be_bytes());
        tcp[12] = 5 << 4;
        tcp[13] = 0x10; // ACK only
        tcp[16..18].copy_from_slice(&0xdead_u16.to_be_bytes());
        pkt.extend_from_slice(&tcp);
        assert!(sniff(&pkt).is_none());
    }

    #[test]
    fn tx_pool_recycles_bounded_buffers_and_drops_oversized() {
        let pool = TxPool::new();
        let buf = pool.take(64);
        assert_eq!(buf.len(), 64);
        assert!(buf.capacity() >= TX_POOL_DEFAULT_CAP);
        pool.put(buf);
        let reused = pool.take(128);
        assert_eq!(reused.len(), 128);
        assert!(reused.capacity() >= TX_POOL_DEFAULT_CAP);

        // Oversized (> 4096) buffers are dropped rather than pooled.
        pool.put(Vec::with_capacity(TX_POOL_MAX_CAP + 1));
        assert!(pool.0.lock().unwrap().is_empty());

        // Pool capacity is bounded at TX_POOL_MAX_BUFFERS.
        for _ in 0..(TX_POOL_MAX_BUFFERS + 10) {
            pool.put(Vec::with_capacity(TX_POOL_DEFAULT_CAP));
        }
        assert_eq!(pool.0.lock().unwrap().len(), TX_POOL_MAX_BUFFERS);
    }

    #[test]
    fn ingress_pool_reuses_slice_buffers_and_caps_capacity() {
        let pool = IngressPool::new();
        let buf = pool.take_slice(b"hello world");
        assert_eq!(&buf, b"hello world");
        let cap = buf.capacity();
        assert!(cap >= INGRESS_POOL_DEFAULT_CAP);
        let ptr = buf.as_ptr();
        pool.put(buf);

        let reused = pool.take_slice(b"next");
        assert_eq!(&reused, b"next");
        assert_eq!(reused.capacity(), cap);
        assert_eq!(reused.as_ptr(), ptr);

        pool.put(Vec::with_capacity(INGRESS_POOL_MAX_CAP + 1));
        assert!(pool.0.lock().unwrap().is_empty());
    }

    #[test]
    fn build_udp_packet_ipv4_and_ipv6_valid_headers_and_checksums() {
        let v4_flow = Flow {
            source: IpEndpoint::new("198.18.0.2".parse().unwrap(), 52805),
            target: IpEndpoint::new("8.8.8.8".parse().unwrap(), 53),
            tcp: false,
        };
        let payload = b"direct-udp-v4-payload";
        let v4_pkt = build_udp_packet(&v4_flow, payload).unwrap();
        let ip4 = Ipv4Packet::new_checked(&v4_pkt).unwrap();
        assert!(ip4.verify_checksum());
        assert_eq!(
            ip4.src_addr(),
            "8.8.8.8".parse::<std::net::Ipv4Addr>().unwrap()
        );
        assert_eq!(
            ip4.dst_addr(),
            "198.18.0.2".parse::<std::net::Ipv4Addr>().unwrap()
        );
        assert_eq!(ip4.next_header(), IpProtocol::Udp);
        let udp4 = UdpPacket::new_checked(ip4.payload()).unwrap();
        assert!(udp4.verify_checksum(&ip4.src_addr().into(), &ip4.dst_addr().into()));
        assert_eq!((udp4.src_port(), udp4.dst_port()), (53, 52805));
        assert_eq!(udp4.payload(), payload);
        TX_POOL.put(v4_pkt);

        let v6_flow = Flow {
            source: IpEndpoint::new("fdfe:dcba:9876::2".parse().unwrap(), 40000),
            target: IpEndpoint::new("2001:4860:4860::8888".parse().unwrap(), 443),
            tcp: false,
        };
        let v6_payload = b"direct-udp-v6-payload";
        let v6_pkt = build_udp_packet(&v6_flow, v6_payload).unwrap();
        let ip6 = Ipv6Packet::new_checked(&v6_pkt).unwrap();
        assert_eq!(
            ip6.src_addr(),
            "2001:4860:4860::8888"
                .parse::<std::net::Ipv6Addr>()
                .unwrap()
        );
        assert_eq!(
            ip6.dst_addr(),
            "fdfe:dcba:9876::2".parse::<std::net::Ipv6Addr>().unwrap()
        );
        assert_eq!(ip6.next_header(), IpProtocol::Udp);
        let udp6 = UdpPacket::new_checked(ip6.payload()).unwrap();
        assert!(udp6.verify_checksum(&ip6.src_addr().into(), &ip6.dst_addr().into()));
        assert_eq!((udp6.src_port(), udp6.dst_port()), (443, 40000));
        assert_eq!(udp6.payload(), v6_payload);
        TX_POOL.put(v6_pkt);

        // Oversized and mismatched IP family return None.
        assert!(build_udp_packet(&v4_flow, &vec![0u8; 65508]).is_none());
        let mixed = Flow {
            source: v4_flow.source,
            target: v6_flow.target,
            tcp: false,
        };
        assert!(build_udp_packet(&mixed, b"x").is_none());
    }

    #[test]
    fn packet_device_rx_token_returns_buffer_to_ingress_pool() {
        INGRESS_POOL.clear();
        let buf = INGRESS_POOL.take_slice(b"tcp-syn-packet");
        let ptr = buf.as_ptr();
        let cap = buf.capacity();
        let (tx, _rx) = mpsc::channel(4);
        let mut device = PacketDevice {
            incoming: VecDeque::from([buf]),
            outgoing: tx,
            mtu: 1500,
        };
        let (rx_token, _tx_token) = device.receive(NetInstant::ZERO).unwrap();
        rx_token.consume(|bytes| assert_eq!(bytes, b"tcp-syn-packet"));

        let reused = INGRESS_POOL.take_slice(b"next");
        assert_eq!(reused.as_ptr(), ptr);
        assert_eq!(reused.capacity(), cap);
        // Dropping an unconsumed Receive also returns its buffer to INGRESS_POOL.
        device.incoming.push_back(reused);
        let (rx_token, _) = device.receive(NetInstant::ZERO).unwrap();
        drop(rx_token);
        let reused_again = INGRESS_POOL.take_slice(b"after-drop");
        assert_eq!(reused_again.as_ptr(), ptr);
        INGRESS_POOL.put(reused_again);
    }
}

#[cfg(test)]
mod tcp_starvation_tests {
    use super::*;
    use async_trait::async_trait;
    use clyntis_config::Config as CoreConfig;
    use smoltcp::phy::ChecksumCapabilities;
    use smoltcp::wire::{Ipv4Address, Ipv4Repr, TcpControl, TcpRepr, UdpRepr};
    use std::sync::atomic::AtomicUsize;

    fn make_ipv4_tcp_syn(
        src: Ipv4Address,
        src_port: u16,
        dst: Ipv4Address,
        dst_port: u16,
    ) -> Vec<u8> {
        let tcp = TcpRepr {
            src_port,
            dst_port,
            control: TcpControl::Syn,
            seq_number: smoltcp::wire::TcpSeqNumber(1000),
            ack_number: None,
            window_len: 65535,
            window_scale: None,
            max_seg_size: Some(1460),
            sack_permitted: false,
            sack_ranges: [None, None, None],
            timestamp: None,
            payload: &[],
        };
        let ip = Ipv4Repr {
            src_addr: src,
            dst_addr: dst,
            next_header: IpProtocol::Tcp,
            payload_len: tcp.buffer_len(),
            hop_limit: 64,
        };
        let mut buf = vec![0u8; ip.buffer_len() + tcp.buffer_len()];
        let mut ip_pkt = Ipv4Packet::new_unchecked(&mut buf);
        ip.emit(&mut ip_pkt, &ChecksumCapabilities::default());
        let mut tcp_pkt = TcpPacket::new_unchecked(ip_pkt.payload_mut());
        tcp.emit(
            &mut tcp_pkt,
            &src.into(),
            &dst.into(),
            &ChecksumCapabilities::default(),
        );
        buf
    }

    fn make_ipv4_udp(src: Ipv4Address, src_port: u16, dst: Ipv4Address, dst_port: u16) -> Vec<u8> {
        let payload = b"udp-flood";
        let udp = UdpRepr { src_port, dst_port };
        let ip = Ipv4Repr {
            src_addr: src,
            dst_addr: dst,
            next_header: IpProtocol::Udp,
            payload_len: udp.header_len() + payload.len(),
            hop_limit: 64,
        };
        let mut buf = vec![0u8; ip.buffer_len() + udp.header_len() + payload.len()];
        let mut ip_pkt = Ipv4Packet::new_unchecked(&mut buf);
        ip.emit(&mut ip_pkt, &ChecksumCapabilities::default());
        let mut udp_pkt = UdpPacket::new_unchecked(ip_pkt.payload_mut());
        udp.emit(
            &mut udp_pkt,
            &src.into(),
            &dst.into(),
            payload.len(),
            |out| out.copy_from_slice(payload),
            &ChecksumCapabilities::default(),
        );
        buf
    }

    struct UdpFloodIo {
        syn: Vec<u8>,
        udp: Vec<u8>,
        recvs: AtomicUsize,
        syn_acks: AtomicUsize,
        second_syn_ack: Arc<Notify>,
    }

    #[async_trait]
    impl PacketIo for UdpFloodIo {
        async fn recv(&self, packet: &mut [u8]) -> Result<usize> {
            let n = self.recvs.fetch_add(1, Ordering::Relaxed);
            if n == 0 {
                packet[..self.syn.len()].copy_from_slice(&self.syn);
                return Ok(self.syn.len());
            }
            // Yield so timers can advance, while keeping `io.recv` immediately
            // ready on every select! pass to simulate sustained UDP traffic.
            tokio::task::yield_now().await;
            packet[..self.udp.len()].copy_from_slice(&self.udp);
            Ok(self.udp.len())
        }

        async fn send(&self, packet: &[u8]) -> Result<()> {
            if let Ok(ip) = Ipv4Packet::new_checked(packet)
                && ip.next_header() == IpProtocol::Tcp
                && let Ok(tcp) = TcpPacket::new_checked(ip.payload())
                && tcp.syn()
                && tcp.ack()
                && self.syn_acks.fetch_add(1, Ordering::Relaxed) + 1 >= 2
            {
                self.second_syn_ack.notify_one();
            }
            Ok(())
        }
    }

    #[test]
    fn should_poll_tcp_and_tcp_wake_progress_when_sleep_elapses_or_wake_pending() {
        assert!(!should_poll_tcp(false, true, false, false));
        assert!(should_poll_tcp(true, false, false, false));
        assert!(should_poll_tcp(false, true, true, false));
        assert!(should_poll_tcp(false, true, false, true));
        assert!(!should_poll_tcp(false, false, true, true));

        let wake = TcpWake::default();
        assert!(!wake.take_pending());
        wake.notify_one();
        assert!(wake.take_pending());
        assert!(!wake.take_pending());
    }

    #[tokio::test]
    async fn tcp_retransmit_progresses_under_sustained_udp_traffic() {
        let core = Core::new(
            CoreConfig::default(),
            Arc::new(clyntis_platform::DefaultHooks),
        )
        .unwrap();
        let src = Ipv4Address::new(198, 18, 0, 2);
        let dst = Ipv4Address::new(93, 184, 216, 34);
        let second_syn_ack = Arc::new(Notify::new());
        let io = Arc::new(UdpFloodIo {
            syn: make_ipv4_tcp_syn(src, 40000, dst, 80),
            udp: make_ipv4_udp(src, 40001, dst, 9999),
            recvs: AtomicUsize::new(0),
            syn_acks: AtomicUsize::new(0),
            second_syn_ack: Arc::clone(&second_syn_ack),
        });
        let runner = tokio::spawn(run(Arc::clone(&core), io.clone()));
        let result = tokio::time::timeout(Duration::from_secs(5), second_syn_ack.notified()).await;
        core.stop.cancel();
        let _ = tokio::time::timeout(Duration::from_secs(2), runner).await;
        assert!(
            result.is_ok(),
            "TCP SYN-ACK retransmit was starved by sustained UDP traffic (syn_acks={})",
            io.syn_acks.load(Ordering::Relaxed)
        );
    }

    struct PoolTrackingIo {
        recycled: std::sync::Mutex<Vec<Vec<u8>>>,
    }

    #[async_trait]
    impl PacketIo for PoolTrackingIo {
        async fn recv(&self, _packet: &mut [u8]) -> Result<usize> {
            Ok(0)
        }
        async fn send(&self, _packet: &[u8]) -> Result<()> {
            Ok(())
        }
        fn recycle_recv_buffer(&self, buf: Vec<u8>) {
            self.recycled.lock().unwrap().push(buf);
        }
        fn try_send_owned(&self, packet: Vec<u8>) -> Result<TrySendPacket> {
            Ok(TrySendPacket::Sent(Some(packet)))
        }
    }

    #[tokio::test]
    async fn send_one_recycles_forwarded_buffers_to_rx_pool_and_tx_buffers_to_tx_pool() {
        TX_POOL.clear();
        let io = PoolTrackingIo {
            recycled: std::sync::Mutex::new(Vec::new()),
        };
        let rx_buf = vec![0u8; 2048];
        let rx_ptr = rx_buf.as_ptr();
        send_one(&io, OutgoingPacket::forwarded(rx_buf))
            .await
            .unwrap();
        {
            let recycled = io.recycled.lock().unwrap();
            assert_eq!(recycled.len(), 1);
            assert_eq!(recycled[0].as_ptr(), rx_ptr);
            assert!(TX_POOL.0.lock().unwrap().is_empty());
        }

        let tx_buf = vec![0u8; 2048];
        let tx_ptr = tx_buf.as_ptr();
        send_one(&io, OutgoingPacket::tx(tx_buf)).await.unwrap();
        assert_eq!(io.recycled.lock().unwrap().len(), 1);
        let pooled = TX_POOL.take(64);
        assert_eq!(pooled.as_ptr(), tx_ptr);
        TX_POOL.put(pooled);
    }

    #[test]
    fn clear_expired_backoff_prevents_busy_loop() {
        let now = Instant::now();
        let mut backoff = Some(now + Duration::from_millis(50));
        clear_expired_backoff(&mut backoff, true, now);
        assert!(backoff.is_some());

        // Reaching the deadline clears the backoff so sleep does not compute Duration::ZERO forever.
        clear_expired_backoff(&mut backoff, true, now + Duration::from_millis(50));
        assert!(backoff.is_none());

        // Losing system_tcp also clears any pending backoff.
        let mut backoff = Some(now + Duration::from_millis(50));
        clear_expired_backoff(&mut backoff, false, now);
        assert!(backoff.is_none());
    }
}
