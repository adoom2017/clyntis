//! Userspace TCP/IP for connections from this node's tailnet addresses, and
//! to its `serve` ports. IP packets go to and come from the WireGuard router.
use crate::tailcfg::FilterRule;
use anyhow::{Result, bail};
use clyntis_protocol::BoxStream;
use smoltcp::{
    iface::{Config, Interface, PollResult, SocketHandle, SocketSet},
    phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken},
    socket::{tcp, udp},
    time::{Duration as NetDuration, Instant as NetInstant},
    wire::{HardwareAddress, IpAddress, IpCidr, IpEndpoint},
};
use std::{
    collections::{BTreeMap, VecDeque},
    io,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::{Notify, mpsc, oneshot, watch},
    time::Instant,
};
use tokio_util::sync::{CancellationToken, PollSender};

/// Tailscale's MTU.
pub const MTU: usize = 1280;
const CHUNK: usize = 8192;
const BUFFER: usize = 64 * 1024;
const COMPACT_BUFFER: usize = 16 * 1024;
const UDP_PACKETS: usize = 64;
const COMPACT_UDP_PACKETS: usize = 16;
const UDP_QUEUE: usize = 64;
const QUEUE: usize = 8;
/// Number of listening smoltcp TCP sockets kept per `serve` port so concurrent
/// SYNs arriving in the same poll batch are accepted instead of RST'd.
const SERVE_BACKLOG: usize = 4;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
/// Retry interval while packets wait for room in a full router queue.
const BACKLOG_RETRY: Duration = Duration::from_millis(10);

/// First local port of outbound connections; `serve` ports stay below it.
const FIRST_PORT: u16 = 49152;
const LAST_PORT: u16 = 65000;

pub enum Command {
    Connect(SocketAddr, oneshot::Sender<Result<BoxStream>>),
    BindUdp {
        ipv6: bool,
        initial_remote: Option<IpAddr>,
        reply: oneshot::Sender<Result<UdpHandle>>,
    },
    Addresses(Vec<ipnet::IpNet>),
}

/// One userspace UDP socket backed by smoltcp inside the Tailscale netstack.
pub struct UdpHandle {
    local: SocketAddr,
    tx: mpsc::Sender<(SocketAddr, Vec<u8>)>,
    rx: tokio::sync::Mutex<mpsc::Receiver<(SocketAddr, Vec<u8>)>>,
    wake: Arc<Notify>,
}
impl UdpHandle {
    pub fn local_addr(&self) -> SocketAddr {
        self.local
    }

    pub async fn send_to(&self, remote: SocketAddr, data: &[u8]) -> Result<()> {
        if remote.is_ipv6() != self.local.is_ipv6() {
            bail!(
                "tailnet UDP address family mismatch: local is {}, target is {remote}",
                self.local
            );
        }
        self.tx
            .send((remote, data.to_vec()))
            .await
            .map_err(|_| anyhow::anyhow!("tailnet UDP socket closed"))?;
        self.wake.notify_one();
        Ok(())
    }

    pub async fn recv_from(&self) -> Result<(SocketAddr, Vec<u8>)> {
        let mut rx = self.rx.lock().await;
        rx.recv()
            .await
            .ok_or_else(|| anyhow::anyhow!("tailnet UDP socket closed"))
    }
}
impl Drop for UdpHandle {
    fn drop(&mut self) {
        self.wake.notify_one();
    }
}

/// Matches an IP address against a Tailscale `FilterRule` selector (`*`, IP,
/// CIDR, or inclusive `start-end` range).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IpMatcher {
    Any,
    Net(ipnet::IpNet),
    Range(IpAddr, IpAddr),
}
impl IpMatcher {
    fn parse(spec: &str, bits: Option<u8>) -> Option<Self> {
        let spec = spec.trim();
        if spec == "*" {
            return Some(Self::Any);
        }
        if spec.is_empty() || spec.starts_with("cap:") {
            return None;
        }
        if let Some((start, end)) = spec.split_once('-') {
            let lo: IpAddr = start.trim().parse().ok()?;
            let hi: IpAddr = end.trim().parse().ok()?;
            if lo.is_ipv4() != hi.is_ipv4() || lo > hi {
                return None;
            }
            return Some(Self::Range(lo, hi));
        }
        if spec.contains('/') {
            return spec.parse::<ipnet::IpNet>().ok().map(Self::Net);
        }
        let ip: IpAddr = spec.parse().ok()?;
        let net = match bits {
            Some(prefix) => ipnet::IpNet::new(ip, prefix).ok()?,
            None => ipnet::IpNet::from(ip),
        };
        Some(Self::Net(net))
    }

    fn contains(&self, ip: IpAddr) -> bool {
        match self {
            Self::Any => true,
            Self::Net(net) => net.contains(&ip),
            Self::Range(lo, hi) => lo.is_ipv4() == ip.is_ipv4() && ip >= *lo && ip <= *hi,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct CompiledRule {
    src: Vec<IpMatcher>,
    dst: Vec<(IpMatcher, u16, u16)>,
    /// Empty means default protocols (ICMPv4=1, TCP=6, UDP=17, ICMPv6=58).
    protos: Vec<u8>,
}
impl CompiledRule {
    fn from_tailcfg(rule: &FilterRule) -> Self {
        let src = rule
            .src_ips
            .iter()
            .enumerate()
            .filter_map(|(index, spec)| IpMatcher::parse(spec, rule.src_bits.get(index).copied()))
            .collect();
        let dst = rule
            .dst_ports
            .iter()
            .filter_map(|range| {
                let matcher = IpMatcher::parse(&range.ip, range.bits)?;
                Some((matcher, range.ports.first, range.ports.last))
            })
            .collect();
        let protos = rule
            .ip_proto
            .iter()
            .filter_map(|&p| u8::try_from(p).ok())
            .collect();
        Self { src, dst, protos }
    }

    fn matches_proto(&self, proto: u8) -> bool {
        if self.protos.is_empty() {
            matches!(proto, 1 | 6 | 17 | 58)
        } else {
            self.protos.contains(&proto)
        }
    }

    fn allows(&self, proto: u8, src: IpAddr, dst: IpAddr, dst_port: Option<u16>) -> bool {
        if !self.matches_proto(proto) || !self.src.iter().any(|m| m.contains(src)) {
            return false;
        }
        self.dst.iter().any(|(m, first, last)| {
            if !m.contains(dst) {
                return false;
            }
            match dst_port {
                Some(port) => port >= *first && port <= *last,
                None => true,
            }
        })
    }
}

/// Compiled Tailscale `PacketFilter` / `PacketFilters` ACL rules.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PacketFilter {
    rules: Vec<CompiledRule>,
}
impl PacketFilter {
    pub fn compile<'a>(rules: impl IntoIterator<Item = &'a FilterRule>) -> Self {
        Self {
            rules: rules.into_iter().map(CompiledRule::from_tailcfg).collect(),
        }
    }

    pub fn allows_tcp(&self, src: IpAddr, dst: IpAddr, dst_port: u16) -> bool {
        self.rules
            .iter()
            .any(|rule| rule.allows(6, src, dst, Some(dst_port)))
    }
}

/// The `serve` ports and the peer addresses allowed on each (`None`: every
/// peer in the network map, which the router already enforces), plus the
/// optional Tailscale `PacketFilter` ACL from the control plane.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Gate {
    pub ports: BTreeMap<u16, Option<Vec<IpAddr>>>,
    pub packet_filter: Option<PacketFilter>,
}
impl Gate {
    /// Whether a decrypted packet may enter the stack. Denied packets vanish
    /// without a RST, so probes cannot tell the port is open.
    fn admits(&self, packet: &[u8]) -> Admission {
        if self.ports.is_empty() && self.packet_filter.is_none() {
            return Admission::Pass;
        }
        let (source, dest, tcp) = match packet.first().map(|b| b >> 4) {
            Some(4) if packet.len() >= 20 => {
                let header = usize::from(packet[0] & 0x0f) * 4;
                if packet[9] != 6 || header < 20 {
                    return Admission::Pass;
                }
                if (u16::from_be_bytes([packet[6], packet[7]]) & 0x3fff) != 0 {
                    return Admission::Denied { syn: false };
                }
                let source: [u8; 4] = packet[12..16].try_into().unwrap();
                let dest: [u8; 4] = packet[16..20].try_into().unwrap();
                (
                    IpAddr::from(source),
                    IpAddr::from(dest),
                    packet.get(header..),
                )
            }
            Some(6) if packet.len() >= 40 => {
                match packet[6] {
                    6 => {}
                    // Extension headers could carry TCP past this check.
                    0 | 43 | 44 | 60 => return Admission::Denied { syn: false },
                    _ => return Admission::Pass,
                }
                let source: [u8; 16] = packet[8..24].try_into().unwrap();
                let dest: [u8; 16] = packet[24..40].try_into().unwrap();
                (IpAddr::from(source), IpAddr::from(dest), packet.get(40..))
            }
            _ => return Admission::Pass,
        };
        let Some(tcp) = tcp.filter(|tcp| tcp.len() >= 14) else {
            return Admission::Denied { syn: false };
        };
        let port = u16::from_be_bytes([tcp[2], tcp[3]]);
        let is_syn = tcp[13] & 0x12 == 0x02;
        match self.ports.get(&port) {
            Some(allow) => {
                if let Some(allowed) = allow
                    && !allowed.contains(&source)
                {
                    return Admission::Denied { syn: is_syn };
                }
                if let Some(filter) = &self.packet_filter
                    && !filter.allows_tcp(source, dest, port)
                {
                    return Admission::Denied { syn: is_syn };
                }
                Admission::Pass
            }
            None => {
                // Replies to our own outbound connections never have SYN without ACK.
                if is_syn
                    && let Some(filter) = &self.packet_filter
                    && !filter.allows_tcp(source, dest, port)
                {
                    return Admission::Denied { syn: false };
                }
                Admission::Pass
            }
        }
    }
}
#[derive(Debug, PartialEq, Eq)]
enum Admission {
    Pass,
    /// `syn`: a connection attempt, counted once.
    Denied {
        syn: bool,
    },
}

/// A connection a peer opened to a `serve` port.
pub struct Accepted {
    pub remote: SocketAddr,
    pub port: u16,
    pub stream: BoxStream,
}

/// Inbound counters for status displays.
#[derive(Debug, Default)]
pub struct ServeStats {
    pub active: AtomicUsize,
    pub accepted: AtomicU64,
    pub denied: AtomicU64,
}

struct PacketDevice {
    incoming: VecDeque<Vec<u8>>,
    outgoing: mpsc::Sender<Vec<u8>>,
}
struct Receive(Vec<u8>);
struct Transmit(mpsc::OwnedPermit<Vec<u8>>);
impl Device for PacketDevice {
    type RxToken<'a> = Receive;
    type TxToken<'a> = Transmit;
    fn receive(&mut self, _: NetInstant) -> Option<(Receive, Transmit)> {
        if self.incoming.is_empty() {
            return None;
        }
        let permit = self.outgoing.clone().try_reserve_owned().ok()?;
        Some((Receive(self.incoming.pop_front()?), Transmit(permit)))
    }
    fn transmit(&mut self, _: NetInstant) -> Option<Transmit> {
        self.outgoing.clone().try_reserve_owned().ok().map(Transmit)
    }
    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = MTU;
        caps.max_burst_size = Some(64);
        caps
    }
}
impl RxToken for Receive {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}
impl TxToken for Transmit {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut bytes = vec![0; len];
        let result = f(&mut bytes);
        self.0.send(bytes);
        result
    }
}

/// One TCP connection as seen by the proxy session.
struct Stream {
    input: mpsc::Receiver<Vec<u8>>,
    pending: Option<(Vec<u8>, usize)>,
    output: Option<PollSender<Vec<u8>>>,
    wake: Arc<Notify>,
}
impl AsyncRead for Stream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 {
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
        let n = buf.remaining().min(bytes.len() - *offset);
        buf.put_slice(&bytes[*offset..*offset + n]);
        *offset += n;
        if *offset == bytes.len() {
            this.pending = None;
        }
        Poll::Ready(Ok(()))
    }
}
impl AsyncWrite for Stream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let Some(output) = this.output.as_mut() else {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        };
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        match output.poll_reserve(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(_)) => Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
            Poll::Ready(Ok(())) => {
                let n = data.len().min(CHUNK);
                let sent = output
                    .send_item(data[..n].to_vec())
                    .map(|()| n)
                    .map_err(|_| io::ErrorKind::BrokenPipe.into());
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
impl Drop for Stream {
    // The stack only runs when woken: let it see the closed channels.
    fn drop(&mut self) {
        self.wake.notify_one();
    }
}

/// Who receives a connection once it is established.
enum Waiter {
    Dial(oneshot::Sender<Result<BoxStream>>),
    /// Accepted on this `serve` port.
    Accept(u16),
}

struct Flow {
    handle: SocketHandle,
    remote: IpAddr,
    /// Ephemeral port held by outbound TCP flows (0 for inbound `serve` flows).
    local_port: u16,
    input: Option<mpsc::Sender<Vec<u8>>>,
    output: mpsc::Receiver<Vec<u8>>,
    pending: Option<(Vec<u8>, usize)>,
    eof: bool,
    /// Until established: where to hand the stream, and when to give up.
    connecting: Option<(Waiter, Instant, Option<Stream>)>,
    inbound: bool,
}
impl Flow {
    fn new(
        handle: SocketHandle,
        remote: IpAddr,
        local_port: u16,
        waiter: Waiter,
        wake: &Arc<Notify>,
    ) -> Self {
        let (input, receiver) = mpsc::channel(QUEUE);
        let (sender, output) = mpsc::channel(QUEUE);
        let stream = Stream {
            input: receiver,
            pending: None,
            output: Some(PollSender::new(sender)),
            wake: wake.clone(),
        };
        Self {
            handle,
            remote,
            local_port,
            input: Some(input),
            output,
            pending: None,
            eof: false,
            inbound: matches!(waiter, Waiter::Accept(_)),
            connecting: Some((waiter, Instant::now() + CONNECT_TIMEOUT, Some(stream))),
        }
    }
}

struct UdpFlow {
    handle: SocketHandle,
    local_port: u16,
    remotes: Vec<IpAddr>,
    input: mpsc::Sender<(SocketAddr, Vec<u8>)>,
    output: mpsc::Receiver<(SocketAddr, Vec<u8>)>,
}
impl UdpFlow {
    fn record_remote(&mut self, ip: IpAddr) {
        if !self.remotes.contains(&ip) && self.remotes.len() < 16 {
            self.remotes.push(ip);
        }
    }
}

fn allocate_ephemeral_port(next_port: &mut u16, is_used: impl Fn(u16) -> bool) -> Option<u16> {
    let total = usize::from(LAST_PORT - FIRST_PORT) + 1;
    for _ in 0..total {
        let candidate = *next_port;
        *next_port = if candidate >= LAST_PORT {
            FIRST_PORT
        } else {
            candidate + 1
        };
        if !is_used(candidate) {
            return Some(candidate);
        }
    }
    None
}

fn tcp_socket_with(buffer: usize) -> tcp::Socket<'static> {
    let mut socket = tcp::Socket::new(
        tcp::SocketBuffer::new(vec![0; buffer]),
        tcp::SocketBuffer::new(vec![0; buffer]),
    );
    socket.set_nagle_enabled(false);
    socket.set_ack_delay(None);
    socket.set_keep_alive(Some(NetDuration::from_secs(30)));
    socket.set_timeout(Some(NetDuration::from_secs(300)));
    socket
}

fn udp_socket_with(packets: usize, buffer: usize) -> udp::Socket<'static> {
    udp::Socket::new(
        udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; packets], vec![0; buffer]),
        udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; packets], vec![0; buffer]),
    )
}

#[cfg(test)]
fn tcp_socket() -> tcp::Socket<'static> {
    tcp_socket_with(BUFFER)
}

/// Keeps a backlog pool of listening sockets per `serve` port once the node
/// has addresses, so concurrent SYNs in the same poll batch are never RST'd.
fn sync_listeners(
    listeners: &mut BTreeMap<u16, Vec<SocketHandle>>,
    sockets: &mut SocketSet<'static>,
    gate: &Gate,
    addressed: bool,
    buffer: usize,
) {
    listeners.retain(|port, handles| {
        let keep = addressed && gate.ports.contains_key(port);
        if !keep {
            for handle in handles.drain(..) {
                sockets.remove(handle);
            }
        }
        keep
    });
    if !addressed {
        return;
    }
    for &port in gate.ports.keys() {
        let pool = listeners.entry(port).or_default();
        while pool.len() < SERVE_BACKLOG {
            let mut socket = tcp_socket_with(buffer);
            match socket.listen(port) {
                Ok(()) => pool.push(sockets.add(socket)),
                Err(error) => {
                    tracing::warn!(port, %error, "Tailscale serve cannot listen");
                    break;
                }
            }
        }
    }
}

/// smoltcp sends one segment per socket per egress pass; keep transmitting
/// until nothing is left or the router queue is full.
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

fn admit(gate: &Gate, stats: &ServeStats, queue: &mut VecDeque<Vec<u8>>, packet: Vec<u8>) {
    match gate.admits(&packet) {
        Admission::Pass => queue.push_back(packet),
        Admission::Denied { syn: true } => {
            stats.denied.fetch_add(1, Ordering::Relaxed);
        }
        Admission::Denied { syn: false } => {}
    }
}

/// The inbound side of [`run`]: which ports to serve, where accepted
/// connections go, and the counters to update.
pub struct Inbound {
    pub gate: watch::Receiver<Gate>,
    pub accepted: mpsc::Sender<Accepted>,
    pub stats: Arc<ServeStats>,
}

/// Runs the stack until `stop`: `commands` opens connections, `incoming`
/// carries decrypted packets from peers, `outgoing` takes packets to encrypt.
/// `open` lists the peer addresses with open connections, so the router
/// keeps only their paths alive.
#[allow(dead_code)]
pub async fn run(
    commands: mpsc::Receiver<Command>,
    incoming: mpsc::Receiver<Vec<u8>>,
    outgoing: mpsc::Sender<Vec<u8>>,
    open: watch::Sender<Vec<IpAddr>>,
    inbound: Inbound,
    stop: CancellationToken,
) {
    run_with_compact(commands, incoming, outgoing, open, inbound, stop, false).await
}

pub(crate) async fn run_with_compact(
    mut commands: mpsc::Receiver<Command>,
    mut incoming: mpsc::Receiver<Vec<u8>>,
    outgoing: mpsc::Sender<Vec<u8>>,
    open: watch::Sender<Vec<IpAddr>>,
    inbound: Inbound,
    stop: CancellationToken,
    compact: bool,
) {
    let buffer = if compact { COMPACT_BUFFER } else { BUFFER };
    let udp_packets = if compact {
        COMPACT_UDP_PACKETS
    } else {
        UDP_PACKETS
    };
    let Inbound {
        mut gate,
        accepted,
        stats,
    } = inbound;
    let mut current = gate.borrow_and_update().clone();
    let mut gate_open = true;
    let mut listeners: BTreeMap<u16, Vec<SocketHandle>> = BTreeMap::new();
    let started = Instant::now();
    let now = || NetInstant::from_millis(started.elapsed().as_millis() as i64);
    let mut device = PacketDevice {
        incoming: VecDeque::new(),
        outgoing,
    };
    let mut config = Config::new(HardwareAddress::Ip);
    config.random_seed = rand::random();
    let mut iface = Interface::new(config, &mut device, now());
    let mut sockets = SocketSet::new(vec![]);
    let mut flows: Vec<Flow> = Vec::new();
    let mut udp_flows: Vec<UdpFlow> = Vec::new();
    let mut next_port: u16 = FIRST_PORT;
    let wake = Arc::new(Notify::new());
    // When smoltcp next needs to run (retransmits, keep-alives, timeouts) or
    // a pending connect expires; otherwise the stack sleeps until woken. A
    // fixed 10 ms tick woke an idle node 100 times a second.
    let mut next: Option<Instant> = None;
    loop {
        let timer = async {
            match next {
                Some(deadline) => tokio::time::sleep_until(deadline).await,
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            biased;
            _ = stop.cancelled() => break,
            changed = gate.changed(), if gate_open => match changed {
                Ok(()) => {
                    current = gate.borrow_and_update().clone();
                    let addressed = !iface.ip_addrs().is_empty();
                    sync_listeners(&mut listeners, &mut sockets, &current, addressed, buffer);
                }
                Err(_) => gate_open = false,
            },
            command = commands.recv() => match command {
                None => break,
                Some(Command::Addresses(addresses)) => {
                    iface.update_ip_addrs(|list| {
                        list.clear();
                        for net in &addresses {
                            let address: IpAddress = net.addr().into();
                            let _ = list.push(IpCidr::new(address, if net.addr().is_ipv4() { 32 } else { 128 }));
                        }
                    });
                    let routes = iface.routes_mut();
                    routes.remove_default_ipv4_route();
                    routes.remove_default_ipv6_route();
                    for net in &addresses {
                        match net.addr() {
                            IpAddr::V4(v4) => { let _ = routes.add_default_ipv4_route(v4); }
                            IpAddr::V6(v6) => { let _ = routes.add_default_ipv6_route(v6); }
                        }
                    }
                    sync_listeners(&mut listeners, &mut sockets, &current, !addresses.is_empty(), buffer);
                }
                Some(Command::Connect(remote, reply)) => {
                    let local = iface.ip_addrs().iter().map(|c| c.address()).find(|a| {
                        matches!((a, remote.ip()), (IpAddress::Ipv4(_), IpAddr::V4(_)) | (IpAddress::Ipv6(_), IpAddr::V6(_)))
                    });
                    let Some(local) = local else {
                        let _ = reply.send(Err(anyhow::anyhow!("this node has no tailnet address for {remote}")));
                        continue;
                    };
                    let Some(local_port) = allocate_ephemeral_port(&mut next_port, |port| {
                        flows.iter().any(|flow| flow.local_port == port)
                            || udp_flows.iter().any(|flow| flow.local_port == port)
                    }) else {
                        let _ = reply.send(Err(anyhow::anyhow!("no free tailnet ephemeral ports")));
                        continue;
                    };
                    let mut socket = tcp_socket_with(buffer);
                    let endpoint = IpEndpoint::new(remote.ip().into(), remote.port());
                    if let Err(error) = socket.connect(iface.context(), endpoint, (local, local_port)) {
                        let _ = reply.send(Err(anyhow::anyhow!("tailnet connect: {error}")));
                        continue;
                    }
                    let handle = sockets.add(socket);
                    flows.push(Flow::new(handle, remote.ip(), local_port, Waiter::Dial(reply), &wake));
                }
                Some(Command::BindUdp { ipv6, initial_remote, reply }) => {
                    let local = iface.ip_addrs().iter().map(|c| c.address()).find(|a| {
                        matches!((a, ipv6), (IpAddress::Ipv4(_), false) | (IpAddress::Ipv6(_), true))
                    });
                    let Some(local) = local else {
                        let family = if ipv6 { "IPv6" } else { "IPv4" };
                        let _ = reply.send(Err(anyhow::anyhow!("this node has no {family} tailnet address for UDP")));
                        continue;
                    };
                    let Some(local_port) = allocate_ephemeral_port(&mut next_port, |port| {
                        flows.iter().any(|flow| flow.local_port == port)
                            || udp_flows.iter().any(|flow| flow.local_port == port)
                    }) else {
                        let _ = reply.send(Err(anyhow::anyhow!("no free tailnet ephemeral ports")));
                        continue;
                    };
                    let mut socket = udp_socket_with(udp_packets, buffer);
                    if let Err(error) = socket.bind((local, local_port)) {
                        let _ = reply.send(Err(anyhow::anyhow!("tailnet UDP bind: {error}")));
                        continue;
                    }
                    let handle = sockets.add(socket);
                    let (in_tx, in_rx) = mpsc::channel(UDP_QUEUE);
                    let (out_tx, out_rx) = mpsc::channel(UDP_QUEUE);
                    let mut remotes = Vec::new();
                    if let Some(ip) = initial_remote {
                        remotes.push(ip);
                    }
                    udp_flows.push(UdpFlow {
                        handle,
                        local_port,
                        remotes,
                        input: in_tx,
                        output: out_rx,
                    });
                    let local_addr = SocketAddr::new(IpAddr::from(local), local_port);
                    let _ = reply.send(Ok(UdpHandle {
                        local: local_addr,
                        tx: out_tx,
                        rx: tokio::sync::Mutex::new(in_rx),
                        wake: wake.clone(),
                    }));
                }
            },
            packet = incoming.recv() => match packet {
                None => break,
                Some(packet) => {
                    admit(&current, &stats, &mut device.incoming, packet);
                    while device.incoming.len() < 256 {
                        let Ok(packet) = incoming.try_recv() else { break };
                        admit(&current, &stats, &mut device.incoming, packet);
                    }
                }
            },
            _ = wake.notified() => {},
            _ = timer => {},
        }
        poll(&mut iface, now(), &mut device, &mut sockets);
        // Any listening socket in the backlog pool that took a SYN carries
        // that connection from now on; replenish its slot immediately so
        // concurrent SYNs in the next batch also find listeners ready.
        for (&port, handles) in listeners.iter_mut() {
            for handle in handles.iter_mut() {
                let socket = sockets.get::<tcp::Socket>(*handle);
                if socket.state() == tcp::State::Listen {
                    continue;
                }
                let remote = socket
                    .remote_endpoint()
                    .map(|endpoint| IpAddr::from(endpoint.addr));
                let mut fresh = tcp_socket_with(buffer);
                if fresh.listen(port).is_err() {
                    continue;
                }
                let taken = std::mem::replace(handle, sockets.add(fresh));
                match remote {
                    Some(remote) => {
                        flows.push(Flow::new(taken, remote, 0, Waiter::Accept(port), &wake))
                    }
                    None => {
                        sockets.remove(taken);
                    }
                }
            }
        }
        flows.retain_mut(|flow| {
            let socket = sockets.get_mut::<tcp::Socket>(flow.handle);
            if let Some((_, deadline, _)) = &flow.connecting {
                match socket.state() {
                    tcp::State::Established => {
                        let (waiter, _, stream) = flow.connecting.take().unwrap();
                        let stream: BoxStream = Box::new(stream.unwrap());
                        match waiter {
                            Waiter::Dial(reply) => {
                                let _ = reply.send(Ok(stream));
                            }
                            Waiter::Accept(port) => {
                                let remote = socket.remote_endpoint().map(|endpoint| {
                                    SocketAddr::new(endpoint.addr.into(), endpoint.port)
                                });
                                let handed = remote.is_some_and(|remote| {
                                    accepted
                                        .try_send(Accepted {
                                            remote,
                                            port,
                                            stream,
                                        })
                                        .is_ok()
                                });
                                if handed {
                                    stats.accepted.fetch_add(1, Ordering::Relaxed);
                                } else {
                                    socket.abort();
                                }
                            }
                        }
                    }
                    tcp::State::Closed | tcp::State::TimeWait => {
                        let (waiter, _, _) = flow.connecting.take().unwrap();
                        if let Waiter::Dial(reply) = waiter {
                            let _ = reply
                                .send(Err(anyhow::anyhow!("tailnet peer refused the connection")));
                        }
                        sockets.remove(flow.handle);
                        return false;
                    }
                    _ if Instant::now() >= *deadline => {
                        let (waiter, _, _) = flow.connecting.take().unwrap();
                        if let Waiter::Dial(reply) = waiter {
                            let _ =
                                reply.send(Err(anyhow::anyhow!("tailnet connection timed out")));
                        }
                        socket.abort();
                        return true;
                    }
                    _ => return true,
                }
            }
            while socket.can_recv() {
                let Some(input) = &flow.input else { break };
                let Ok(permit) = input.try_reserve() else {
                    if input.is_closed() {
                        socket.abort();
                    }
                    break;
                };
                let _ = socket.recv(|bytes| {
                    let n = bytes.len().min(CHUNK);
                    permit.send(bytes[..n].to_vec());
                    (n, ())
                });
            }
            if !socket.may_recv() && flow.connecting.is_none() {
                flow.input.take();
            }
            while socket.can_send() {
                if flow.pending.is_none() && !flow.eof {
                    match flow.output.try_recv() {
                        Ok(bytes) => flow.pending = Some((bytes, 0)),
                        Err(mpsc::error::TryRecvError::Disconnected) => flow.eof = true,
                        Err(mpsc::error::TryRecvError::Empty) => break,
                    }
                }
                let Some((bytes, offset)) = flow.pending.as_mut() else {
                    if flow.eof {
                        socket.close();
                    }
                    break;
                };
                let n = socket.send_slice(&bytes[*offset..]).unwrap_or(0);
                if n == 0 {
                    break;
                }
                *offset += n;
                if *offset == bytes.len() {
                    flow.pending = None;
                }
            }
            if !socket.is_open() {
                sockets.remove(flow.handle);
                false
            } else {
                true
            }
        });
        udp_flows.retain_mut(|flow| {
            let socket = sockets.get_mut::<udp::Socket>(flow.handle);
            let mut closed = flow.input.is_closed();
            while socket.can_recv() {
                if closed {
                    let _ = socket.recv();
                    break;
                }
                let Ok(permit) = flow.input.try_reserve() else {
                    if flow.input.is_closed() {
                        closed = true;
                    }
                    break;
                };
                match socket.recv() {
                    Ok((payload, meta)) => {
                        let remote =
                            SocketAddr::new(IpAddr::from(meta.endpoint.addr), meta.endpoint.port);
                        permit.send((remote, payload.to_vec()));
                        flow.record_remote(remote.ip());
                    }
                    Err(_) => break,
                }
            }
            while !closed && socket.can_send() {
                match flow.output.try_recv() {
                    Ok((remote, payload)) => {
                        flow.record_remote(remote.ip());
                        let endpoint = IpEndpoint::new(remote.ip().into(), remote.port());
                        let _ = socket.send_slice(&payload, udp::UdpMetadata::from(endpoint));
                    }
                    Err(mpsc::error::TryRecvError::Disconnected) => {
                        closed = true;
                        break;
                    }
                    Err(mpsc::error::TryRecvError::Empty) => break,
                }
            }
            if closed || !socket.is_open() {
                socket.close();
                sockets.remove(flow.handle);
                false
            } else {
                true
            }
        });
        poll(&mut iface, now(), &mut device, &mut sockets);
        stats.active.store(
            flows.iter().filter(|flow| flow.inbound).count(),
            Ordering::Relaxed,
        );
        let mut remotes: Vec<IpAddr> = flows
            .iter()
            .map(|flow| flow.remote)
            .chain(
                udp_flows
                    .iter()
                    .flat_map(|flow| flow.remotes.iter().copied()),
            )
            .collect();
        remotes.sort();
        remotes.dedup();
        open.send_if_modified(|current| {
            let changed = *current != remotes;
            if changed {
                *current = remotes;
            }
            changed
        });
        next = next_poll(&mut iface, now(), &device, &sockets, &flows);
    }
}

/// When the loop must run again without being woken: smoltcp's own timers,
/// the earliest connect deadline, and soon while packets wait for queue room.
fn next_poll(
    iface: &mut Interface,
    now: NetInstant,
    device: &PacketDevice,
    sockets: &SocketSet<'_>,
    flows: &[Flow],
) -> Option<Instant> {
    let start = Instant::now();
    let mut next = iface
        .poll_delay(now, sockets)
        .map(|delay| start + Duration::from_micros(delay.total_micros()));
    let mut earliest = |at: Instant| next = Some(next.map_or(at, |n| n.min(at)));
    for flow in flows {
        if let Some((_, deadline, _)) = &flow.connecting {
            earliest(*deadline);
        }
    }
    if !device.incoming.is_empty() || device.outgoing.capacity() == 0 {
        earliest(start + BACKLOG_RETRY);
    }
    next
}

/// Handle used by the node to open connections.
#[derive(Clone)]
pub struct Handle {
    pub commands: mpsc::Sender<Command>,
}
impl Handle {
    pub async fn connect(&self, remote: SocketAddr) -> Result<BoxStream> {
        let (reply, result) = oneshot::channel();
        if self
            .commands
            .send(Command::Connect(remote, reply))
            .await
            .is_err()
        {
            bail!("Tailscale node stopped");
        }
        result
            .await
            .map_err(|_| anyhow::anyhow!("Tailscale node stopped"))?
    }

    pub async fn bind_udp(&self, ipv6: bool, initial_remote: Option<IpAddr>) -> Result<UdpHandle> {
        let (reply, result) = oneshot::channel();
        if self
            .commands
            .send(Command::BindUdp {
                ipv6,
                initial_remote,
                reply,
            })
            .await
            .is_err()
        {
            bail!("Tailscale node stopped");
        }
        result
            .await
            .map_err(|_| anyhow::anyhow!("Tailscale node stopped"))?
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// A peer stack listening on 100.64.0.2:80 that echoes what it receives,
    /// fed by `run`'s outgoing packets and answering into its incoming ones.
    async fn echo_peer(mut from: mpsc::Receiver<Vec<u8>>, to: mpsc::Sender<Vec<u8>>) {
        let (sink, mut sent) = mpsc::channel(256);
        let mut device = PacketDevice {
            incoming: VecDeque::new(),
            outgoing: sink,
        };
        let started = Instant::now();
        let now = || NetInstant::from_millis(started.elapsed().as_millis() as i64);
        let mut iface = Interface::new(Config::new(HardwareAddress::Ip), &mut device, now());
        iface.update_ip_addrs(|list| {
            let _ = list.push(IpCidr::new(IpAddress::v4(100, 64, 0, 2), 32));
        });
        let mut sockets = SocketSet::new(vec![]);
        let mut socket = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0; BUFFER]),
            tcp::SocketBuffer::new(vec![0; BUFFER]),
        );
        socket.listen(80).unwrap();
        let handle = sockets.add(socket);
        loop {
            while let Ok(packet) = from.try_recv() {
                device.incoming.push_back(packet);
            }
            poll(&mut iface, now(), &mut device, &mut sockets);
            let socket = sockets.get_mut::<tcp::Socket>(handle);
            if socket.can_recv() && socket.can_send() {
                let data = socket.recv(|b| (b.len(), b.to_vec())).unwrap();
                socket.send_slice(&data).unwrap();
            }
            if socket.state() == tcp::State::CloseWait {
                socket.close();
            }
            poll(&mut iface, now(), &mut device, &mut sockets);
            while let Ok(packet) = sent.try_recv() {
                if to.send(packet).await.is_err() {
                    return;
                }
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    }

    fn inbound(gate: Gate) -> (watch::Sender<Gate>, Inbound, mpsc::Receiver<Accepted>) {
        let (gate, gate_rx) = watch::channel(gate);
        let (accepted, accepted_rx) = mpsc::channel(8);
        let inbound = Inbound {
            gate: gate_rx,
            accepted,
            stats: Arc::new(ServeStats::default()),
        };
        (gate, inbound, accepted_rx)
    }

    /// A peer stack at `source` that opens `count` connections to
    /// 100.64.0.1:`port` one after another, keeping each open, and reports
    /// each echoed greeting. `states` shows every client socket's state.
    async fn dialing_peer(
        source: IpAddress,
        port: u16,
        count: usize,
        mut from: mpsc::Receiver<Vec<u8>>,
        to: mpsc::Sender<Vec<u8>>,
        echoed: mpsc::Sender<String>,
        states: watch::Sender<Vec<tcp::State>>,
    ) {
        let (sink, mut sent) = mpsc::channel(256);
        let mut device = PacketDevice {
            incoming: VecDeque::new(),
            outgoing: sink,
        };
        let started = Instant::now();
        let now = || NetInstant::from_millis(started.elapsed().as_millis() as i64);
        let mut iface = Interface::new(Config::new(HardwareAddress::Ip), &mut device, now());
        iface.update_ip_addrs(|list| {
            let _ = list.push(IpCidr::new(source, 32));
        });
        match source {
            IpAddress::Ipv4(v4) => {
                let _ = iface.routes_mut().add_default_ipv4_route(v4);
            }
            IpAddress::Ipv6(_) => unreachable!(),
        }
        let mut sockets = SocketSet::new(vec![]);
        struct Client {
            handle: SocketHandle,
            greeted: bool,
            received: Vec<u8>,
            done: bool,
        }
        let mut clients: Vec<Client> = Vec::new();
        loop {
            if clients.len() < count && clients.iter().all(|client| client.done) {
                let mut socket = tcp_socket();
                let local = 40000 + clients.len() as u16;
                socket
                    .connect(iface.context(), (IpAddress::v4(100, 64, 0, 1), port), local)
                    .unwrap();
                clients.push(Client {
                    handle: sockets.add(socket),
                    greeted: false,
                    received: Vec::new(),
                    done: false,
                });
            }
            while let Ok(packet) = from.try_recv() {
                device.incoming.push_back(packet);
            }
            poll(&mut iface, now(), &mut device, &mut sockets);
            for (index, client) in clients.iter_mut().enumerate() {
                let socket = sockets.get_mut::<tcp::Socket>(client.handle);
                let greeting = format!("hello {index}");
                if !client.greeted && socket.can_send() {
                    socket.send_slice(greeting.as_bytes()).unwrap();
                    client.greeted = true;
                }
                if socket.can_recv() {
                    socket
                        .recv(|bytes| {
                            client.received.extend_from_slice(bytes);
                            (bytes.len(), ())
                        })
                        .unwrap();
                }
                if !client.done && client.received.len() == greeting.len() {
                    client.done = true;
                    let _ = echoed.try_send(String::from_utf8_lossy(&client.received).into_owned());
                }
            }
            states.send_replace(
                clients
                    .iter()
                    .map(|client| sockets.get::<tcp::Socket>(client.handle).state())
                    .collect(),
            );
            poll(&mut iface, now(), &mut device, &mut sockets);
            while let Ok(packet) = sent.try_recv() {
                if to.send(packet).await.is_err() {
                    return;
                }
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    }

    /// Echoes every accepted connection.
    async fn echo_accepted(
        mut accepted: mpsc::Receiver<Accepted>,
        seen: mpsc::Sender<(SocketAddr, u16)>,
    ) {
        while let Some(Accepted {
            remote,
            port,
            stream,
        }) = accepted.recv().await
        {
            let _ = seen.send((remote, port)).await;
            tokio::spawn(async move {
                let (mut read, mut write) = tokio::io::split(stream);
                let _ = tokio::io::copy(&mut read, &mut write).await;
            });
        }
    }

    fn served(port: u16, allow: Option<Vec<IpAddr>>) -> Gate {
        Gate {
            ports: BTreeMap::from([(port, allow)]),
            packet_filter: None,
        }
    }

    /// Starts this node's stack at 100.64.0.1 with `gate`, and a dialing
    /// peer at `source`.
    async fn serving(
        gate: Gate,
        source: IpAddress,
        port: u16,
        count: usize,
    ) -> (
        CancellationToken,
        Arc<ServeStats>,
        mpsc::Receiver<String>,
        mpsc::Receiver<(SocketAddr, u16)>,
        watch::Receiver<Vec<tcp::State>>,
    ) {
        let (commands, command_rx) = mpsc::channel(4);
        let (to_stack, incoming) = mpsc::channel(256);
        let (outgoing, from_stack) = mpsc::channel(256);
        let (open, _open_rx) = watch::channel(Vec::new());
        let stop = CancellationToken::new();
        let (gate, inbound, accepted) = inbound(gate);
        let stats = inbound.stats.clone();
        tokio::spawn(run(
            command_rx,
            incoming,
            outgoing,
            open,
            inbound,
            stop.clone(),
        ));
        commands
            .send(Command::Addresses(vec!["100.64.0.1/32".parse().unwrap()]))
            .await
            .unwrap();
        let (echoed_tx, echoed) = mpsc::channel(8);
        let (states_tx, states) = watch::channel(Vec::new());
        let (seen_tx, seen) = mpsc::channel(8);
        tokio::spawn(echo_accepted(accepted, seen_tx));
        tokio::spawn(dialing_peer(
            source, port, count, from_stack, to_stack, echoed_tx, states_tx,
        ));
        tokio::spawn(async move {
            // Keep the gate's sender (and the stack's commands) alive.
            let _keep = (gate, commands);
            std::future::pending::<()>().await;
        });
        (stop, stats, echoed, seen, states)
    }

    #[tokio::test]
    async fn accepts_peer_connections_on_serve_ports_one_after_another() {
        let peer = IpAddress::v4(100, 64, 0, 2);
        let (stop, stats, mut echoed, mut seen, _) =
            serving(served(47821, None), peer, 47821, 2).await;
        for index in 0..2 {
            let reply = tokio::time::timeout(Duration::from_secs(5), echoed.recv())
                .await
                .expect("echo timed out")
                .unwrap();
            assert_eq!(reply, format!("hello {index}"));
            let (remote, port) = seen.recv().await.unwrap();
            assert_eq!(
                remote,
                SocketAddr::new("100.64.0.2".parse().unwrap(), 40000 + index)
            );
            assert_eq!(port, 47821);
        }
        // The first connection stayed open while the second was accepted.
        assert_eq!(stats.accepted.load(Ordering::Relaxed), 2);
        assert_eq!(stats.active.load(Ordering::Relaxed), 2);
        stop.cancel();
    }

    #[tokio::test]
    async fn drops_syns_from_peers_not_allowed_without_a_reset() {
        let peer = IpAddress::v4(100, 64, 0, 2);
        let allowed = vec!["100.64.0.9".parse().unwrap()];
        let (stop, stats, mut echoed, mut seen, mut states) =
            serving(served(47821, Some(allowed)), peer, 47821, 1).await;
        tokio::time::timeout(Duration::from_secs(5), async {
            while stats.denied.load(Ordering::Relaxed) == 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("SYN was not counted as denied");
        tokio::time::sleep(Duration::from_millis(1500)).await;
        assert!(echoed.try_recv().is_err());
        assert!(seen.try_recv().is_err());
        // No RST: the peer is still waiting for an answer.
        assert_eq!(*states.borrow_and_update(), vec![tcp::State::SynSent]);
        stop.cancel();
    }

    #[test]
    fn gate_checks_only_tcp_to_serve_ports() {
        fn tcp_v4(source: [u8; 4], port: u16, flags: u8) -> Vec<u8> {
            let mut packet = vec![0; 40];
            packet[0] = 0x45;
            packet[9] = 6;
            packet[12..16].copy_from_slice(&source);
            packet[16..20].copy_from_slice(&[100, 64, 0, 1]);
            packet[22..24].copy_from_slice(&port.to_be_bytes());
            packet[33] = flags;
            packet
        }
        let gate = served(47821, Some(vec!["100.64.0.2".parse().unwrap()]));
        assert_eq!(
            gate.admits(&tcp_v4([100, 64, 0, 2], 47821, 0x02)),
            Admission::Pass
        );
        assert_eq!(
            gate.admits(&tcp_v4([100, 64, 0, 3], 47821, 0x02)),
            Admission::Denied { syn: true }
        );
        assert_eq!(
            gate.admits(&tcp_v4([100, 64, 0, 3], 47821, 0x10)),
            Admission::Denied { syn: false }
        );
        // Replies to our own outbound connections are never filtered.
        assert_eq!(
            gate.admits(&tcp_v4([100, 64, 0, 3], 49200, 0x12)),
            Admission::Pass
        );
        let mut udp = tcp_v4([100, 64, 0, 3], 47821, 0x02);
        udp[9] = 17;
        assert_eq!(gate.admits(&udp), Admission::Pass);
        // IPv6 extension headers could hide TCP from the check.
        let mut v6 = vec![0; 60];
        v6[0] = 0x60;
        v6[6] = 0;
        assert_eq!(gate.admits(&v6), Admission::Denied { syn: false });
        assert_eq!(
            served(47821, None).admits(&tcp_v4([100, 64, 0, 3], 47821, 0x02)),
            Admission::Pass
        );
        // Fragmented IPv4 packets on controlled ports must be rejected.
        let mut mf = tcp_v4([100, 64, 0, 2], 47821, 0x02);
        mf[6] = 0x20;
        assert_eq!(gate.admits(&mf), Admission::Denied { syn: false });
        let mut offset = tcp_v4([100, 64, 0, 2], 47821, 0x02);
        offset[7] = 0x01;
        assert_eq!(gate.admits(&offset), Admission::Denied { syn: false });
        // DF (Don't Fragment) is not fragmented and still passes for allowed peers.
        let mut df = tcp_v4([100, 64, 0, 2], 47821, 0x02);
        df[6] = 0x40;
        assert_eq!(gate.admits(&df), Admission::Pass);
    }

    #[test]
    fn gate_enforces_tailscale_packet_filter_with_serve_allow() {
        use crate::tailcfg::{FilterRule, NetPortRange, PortRange};
        fn tcp_v4(source: [u8; 4], dest: [u8; 4], port: u16, flags: u8) -> Vec<u8> {
            let mut packet = vec![0; 40];
            packet[0] = 0x45;
            packet[9] = 6;
            packet[12..16].copy_from_slice(&source);
            packet[16..20].copy_from_slice(&dest);
            packet[22..24].copy_from_slice(&port.to_be_bytes());
            packet[33] = flags;
            packet
        }
        let rules = vec![
            FilterRule {
                src_ips: vec!["100.64.0.2".into(), "100.64.1.0/24".into()],
                src_bits: vec![],
                dst_ports: vec![NetPortRange {
                    ip: "100.64.0.1".into(),
                    bits: None,
                    ports: PortRange {
                        first: 47821,
                        last: 47821,
                    },
                }],
                ip_proto: vec![6],
            },
            // UDP-only rule must not admit TCP.
            FilterRule {
                src_ips: vec!["100.64.0.9".into()],
                src_bits: vec![],
                dst_ports: vec![NetPortRange {
                    ip: "*".into(),
                    bits: None,
                    ports: PortRange {
                        first: 0,
                        last: 65535,
                    },
                }],
                ip_proto: vec![17],
            },
        ];
        // Even with `serve.allow: None` (all peers), PacketFilter restricts access.
        let gate = Gate {
            ports: BTreeMap::from([(47821, None)]),
            packet_filter: Some(PacketFilter::compile(&rules)),
        };
        assert_eq!(
            gate.admits(&tcp_v4([100, 64, 0, 2], [100, 64, 0, 1], 47821, 0x02)),
            Admission::Pass
        );
        assert_eq!(
            gate.admits(&tcp_v4([100, 64, 1, 55], [100, 64, 0, 1], 47821, 0x02)),
            Admission::Pass
        );
        // Peer not matching PacketFilter is denied even though serve.allow is None.
        assert_eq!(
            gate.admits(&tcp_v4([100, 64, 0, 3], [100, 64, 0, 1], 47821, 0x02)),
            Admission::Denied { syn: true }
        );
        // Peer with UDP-only ACL rule is denied on TCP.
        assert_eq!(
            gate.admits(&tcp_v4([100, 64, 0, 9], [100, 64, 0, 1], 47821, 0x02)),
            Admission::Denied { syn: true }
        );
        // Replies (SYN-ACK) to our own outbound connections still pass.
        assert_eq!(
            gate.admits(&tcp_v4([100, 64, 0, 3], [100, 64, 0, 1], 49200, 0x12)),
            Admission::Pass
        );
        // Empty PacketFilter (`[]`) denies all inbound SYNs.
        let deny_all = Gate {
            ports: BTreeMap::from([(47821, None)]),
            packet_filter: Some(PacketFilter::compile(std::iter::empty::<&FilterRule>())),
        };
        assert_eq!(
            deny_all.admits(&tcp_v4([100, 64, 0, 2], [100, 64, 0, 1], 47821, 0x02)),
            Admission::Denied { syn: true }
        );
    }

    #[test]
    fn outbound_ports_stay_out_of_the_serve_range() {
        let mut port = FIRST_PORT;
        for _ in 0..40000 {
            let allocated = allocate_ephemeral_port(&mut port, |_| false).unwrap();
            assert!((FIRST_PORT..=LAST_PORT).contains(&allocated));
        }
    }

    #[test]
    fn ephemeral_port_allocator_skips_active_ports_on_wraparound() {
        let mut next = LAST_PORT;
        let held = [FIRST_PORT, FIRST_PORT + 1];
        assert_eq!(
            allocate_ephemeral_port(&mut next, |p| held.contains(&p)),
            Some(LAST_PORT)
        );
        // Wraps past FIRST_PORT and FIRST_PORT + 1 which are held by active flows.
        assert_eq!(
            allocate_ephemeral_port(&mut next, |p| held.contains(&p)),
            Some(FIRST_PORT + 2)
        );
        assert_eq!(
            allocate_ephemeral_port(&mut next, |p| held.contains(&p)),
            Some(FIRST_PORT + 3)
        );
        // When every port in the range is occupied, returns None instead of colliding.
        assert_eq!(allocate_ephemeral_port(&mut next, |_| true), None);
    }

    #[tokio::test]
    async fn serve_backlog_accepts_concurrent_syns_in_same_batch_without_rst() {
        let (served_commands, served_rx) = mpsc::channel(4);
        let (to_served, served_in) = mpsc::channel(1024);
        let (to_client, mut client_in) = mpsc::channel(1024);
        let (served_open, _) = watch::channel(Vec::new());
        let stop = CancellationToken::new();
        let (_gate, served_inbound, mut accepted) = inbound(served(47821, None));
        let stats = served_inbound.stats.clone();
        tokio::spawn(run(
            served_rx,
            served_in,
            to_client,
            served_open,
            served_inbound,
            stop.clone(),
        ));
        served_commands
            .send(Command::Addresses(vec!["100.64.0.1/32".parse().unwrap()]))
            .await
            .unwrap();
        // Give the stack a moment to apply the address and open the 4-slot listener pool.
        tokio::time::sleep(Duration::from_millis(20)).await;
        tokio::spawn(async move {
            while let Some(Accepted { stream, .. }) = accepted.recv().await {
                tokio::spawn(async move {
                    let (mut read, mut write) = tokio::io::split(stream);
                    let _ = tokio::io::copy(&mut read, &mut write).await;
                });
            }
        });

        // Build a peer stack that opens SERVE_BACKLOG (4) TCP connections
        // simultaneously and flushes all 4 SYNs into `to_served` in one burst!
        let (sink, mut sent) = mpsc::channel(256);
        let mut device = PacketDevice {
            incoming: VecDeque::new(),
            outgoing: sink,
        };
        let started = Instant::now();
        let now = || NetInstant::from_millis(started.elapsed().as_millis() as i64);
        let mut iface = Interface::new(Config::new(HardwareAddress::Ip), &mut device, now());
        iface.update_ip_addrs(|list| {
            let _ = list.push(IpCidr::new(IpAddress::v4(100, 64, 0, 2), 32));
        });
        let _ = iface
            .routes_mut()
            .add_default_ipv4_route(smoltcp::wire::Ipv4Address::new(100, 64, 0, 2));
        let mut sockets = SocketSet::new(vec![]);
        let mut handles = Vec::new();
        for i in 0..SERVE_BACKLOG {
            let mut sock = tcp_socket();
            sock.connect(
                iface.context(),
                (IpAddress::v4(100, 64, 0, 1), 47821),
                41000 + i as u16,
            )
            .unwrap();
            handles.push(sockets.add(sock));
        }
        poll(&mut iface, now(), &mut device, &mut sockets);
        let mut initial_syns = Vec::new();
        while let Ok(pkt) = sent.try_recv() {
            initial_syns.push(pkt);
        }
        assert_eq!(initial_syns.len(), SERVE_BACKLOG);
        for pkt in initial_syns {
            to_served.send(pkt).await.unwrap();
        }

        let mut greeted = [false; SERVE_BACKLOG];
        let mut received = vec![Vec::new(); SERVE_BACKLOG];
        let deadline = Instant::now() + Duration::from_secs(5);
        while received.iter().any(|r| r.len() < 4) {
            assert!(
                Instant::now() < deadline,
                "concurrent SYN backlog connections did not complete; states={:?}",
                handles
                    .iter()
                    .map(|h| sockets.get::<tcp::Socket>(*h).state())
                    .collect::<Vec<_>>()
            );
            while let Ok(pkt) = client_in.try_recv() {
                device.incoming.push_back(pkt);
            }
            poll(&mut iface, now(), &mut device, &mut sockets);
            for (i, &h) in handles.iter().enumerate() {
                let sock = sockets.get_mut::<tcp::Socket>(h);
                assert_ne!(
                    sock.state(),
                    tcp::State::Closed,
                    "concurrent SYN #{i} received RST"
                );
                if !greeted[i] && sock.can_send() {
                    sock.send_slice(format!("ok-{i}").as_bytes()).unwrap();
                    greeted[i] = true;
                }
                if sock.can_recv() {
                    let _ = sock.recv(|b| {
                        received[i].extend_from_slice(b);
                        (b.len(), ())
                    });
                }
            }
            poll(&mut iface, now(), &mut device, &mut sockets);
            while let Ok(pkt) = sent.try_recv() {
                to_served.send(pkt).await.unwrap();
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        for (i, got) in received.iter().enumerate() {
            assert_eq!(got, format!("ok-{i}").as_bytes());
        }
        assert_eq!(stats.accepted.load(Ordering::Relaxed), SERVE_BACKLOG as u64);
        assert_eq!(stats.active.load(Ordering::Relaxed), SERVE_BACKLOG);
        stop.cancel();
    }

    #[tokio::test]
    async fn udp_round_trips_ipv4_and_ipv6_and_tracks_open_peers() {
        let (a_cmd, a_rx) = mpsc::channel(8);
        let (b_cmd, b_rx) = mpsc::channel(8);
        let (to_a, a_in) = mpsc::channel(256);
        let (to_b, b_in) = mpsc::channel(256);
        let (a_open, mut a_open_rx) = watch::channel(Vec::new());
        let (b_open, _) = watch::channel(Vec::new());
        let stop = CancellationToken::new();
        let (_g1, a_inbound, _) = inbound(Gate::default());
        let (_g2, b_inbound, _) = inbound(Gate::default());
        tokio::spawn(run(a_rx, a_in, to_b, a_open, a_inbound, stop.clone()));
        tokio::spawn(run(b_rx, b_in, to_a, b_open, b_inbound, stop.clone()));

        a_cmd
            .send(Command::Addresses(vec![
                "100.64.0.1/32".parse().unwrap(),
                "fd7a:115c:a1e0::1/128".parse().unwrap(),
            ]))
            .await
            .unwrap();
        b_cmd
            .send(Command::Addresses(vec![
                "100.64.0.2/32".parse().unwrap(),
                "fd7a:115c:a1e0::2/128".parse().unwrap(),
            ]))
            .await
            .unwrap();

        let a = Handle { commands: a_cmd };
        let b = Handle { commands: b_cmd };

        // IPv4 UDP round-trip
        let udp_a4 = a
            .bind_udp(false, Some("100.64.0.2".parse().unwrap()))
            .await
            .unwrap();
        let udp_b4 = b.bind_udp(false, None).await.unwrap();
        udp_a4
            .send_to(udp_b4.local_addr(), b"ping-v4")
            .await
            .unwrap();
        let (from, data) = tokio::time::timeout(Duration::from_secs(3), udp_b4.recv_from())
            .await
            .expect("v4 UDP recv timed out")
            .unwrap();
        assert_eq!(from, udp_a4.local_addr());
        assert_eq!(data, b"ping-v4");
        udp_b4.send_to(from, b"pong-v4").await.unwrap();
        let (from, data) = tokio::time::timeout(Duration::from_secs(3), udp_a4.recv_from())
            .await
            .expect("v4 UDP reply timed out")
            .unwrap();
        assert_eq!(from, udp_b4.local_addr());
        assert_eq!(data, b"pong-v4");
        assert!(
            a_open_rx
                .borrow_and_update()
                .contains(&"100.64.0.2".parse::<IpAddr>().unwrap())
        );

        // IPv6 UDP round-trip
        let udp_a6 = a
            .bind_udp(true, Some("fd7a:115c:a1e0::2".parse().unwrap()))
            .await
            .unwrap();
        let udp_b6 = b.bind_udp(true, None).await.unwrap();
        udp_a6
            .send_to(udp_b6.local_addr(), b"ping-v6")
            .await
            .unwrap();
        let (from, data) = tokio::time::timeout(Duration::from_secs(3), udp_b6.recv_from())
            .await
            .expect("v6 UDP recv timed out")
            .unwrap();
        assert_eq!(from, udp_a6.local_addr());
        assert_eq!(data, b"ping-v6");
        udp_b6.send_to(from, b"pong-v6").await.unwrap();
        let (from, data) = tokio::time::timeout(Duration::from_secs(3), udp_a6.recv_from())
            .await
            .expect("v6 UDP reply timed out")
            .unwrap();
        assert_eq!(from, udp_b6.local_addr());
        assert_eq!(data, b"pong-v6");

        // Dropping UDP handles removes peer IPs from `open`.
        drop(udp_a4);
        drop(udp_a6);
        tokio::time::timeout(
            Duration::from_secs(3),
            a_open_rx.wait_for(|open| open.is_empty()),
        )
        .await
        .expect("closed UDP handles still listed in open")
        .unwrap();
        stop.cancel();
    }

    /// Two nodes' stacks back to back, as with a phone running Clyntis: the
    /// served side speaks first (a TLS server's certificate flight), then
    /// both directions carry bulk data.
    #[tokio::test]
    async fn served_connections_carry_server_first_and_bulk_data() {
        let (served_commands, served_rx) = mpsc::channel(4);
        let (client_commands, client_rx) = mpsc::channel(4);
        let (to_served, served_in) = mpsc::channel(1024);
        let (to_client, client_in) = mpsc::channel(1024);
        let (served_open, _) = watch::channel(Vec::new());
        let (client_open, _) = watch::channel(Vec::new());
        let stop = CancellationToken::new();
        let (_gate, served_inbound, mut accepted) = inbound(served(47821, None));
        let (_none, client_inbound, _) = inbound(Gate::default());
        tokio::spawn(run(
            served_rx,
            served_in,
            to_client,
            served_open,
            served_inbound,
            stop.clone(),
        ));
        tokio::spawn(run(
            client_rx,
            client_in,
            to_served,
            client_open,
            client_inbound,
            stop.clone(),
        ));
        served_commands
            .send(Command::Addresses(vec!["100.64.0.1/32".parse().unwrap()]))
            .await
            .unwrap();
        client_commands
            .send(Command::Addresses(vec!["100.64.0.2/32".parse().unwrap()]))
            .await
            .unwrap();
        tokio::spawn(async move {
            while let Some(Accepted { stream, .. }) = accepted.recv().await {
                tokio::spawn(async move {
                    let (mut read, mut write) = tokio::io::split(stream);
                    write.write_all(&[7; 6000]).await.unwrap();
                    let _ = tokio::io::copy(&mut read, &mut write).await;
                });
            }
        });
        let handle = Handle {
            commands: client_commands,
        };
        let mut stream = tokio::time::timeout(
            Duration::from_secs(5),
            handle.connect("100.64.0.1:47821".parse().unwrap()),
        )
        .await
        .expect("connect timed out")
        .unwrap();
        let mut flight = vec![0; 6000];
        tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut flight))
            .await
            .expect("server flight timed out")
            .unwrap();
        assert!(flight.iter().all(|&b| b == 7));
        let (mut read, mut write) = tokio::io::split(stream);
        let writer = tokio::spawn(async move {
            write.write_all(&vec![3; 300_000]).await.unwrap();
            write
        });
        let mut back = vec![0; 300_000];
        tokio::time::timeout(Duration::from_secs(10), read.read_exact(&mut back))
            .await
            .expect("bulk echo timed out")
            .unwrap();
        assert!(back.iter().all(|&b| b == 3));
        let _write = writer.await.unwrap();
        stop.cancel();
    }

    #[tokio::test]
    async fn connects_and_carries_data_without_a_periodic_tick() {
        let (commands, command_rx) = mpsc::channel(4);
        let (to_stack, incoming) = mpsc::channel(256);
        let (outgoing, from_stack) = mpsc::channel(256);
        let (open, mut open_rx) = watch::channel(Vec::new());
        let stop = CancellationToken::new();
        let (_gate, inbound, _accepted) = inbound(Gate::default());
        tokio::spawn(run(
            command_rx,
            incoming,
            outgoing,
            open,
            inbound,
            stop.clone(),
        ));
        tokio::spawn(echo_peer(from_stack, to_stack));
        commands
            .send(Command::Addresses(vec!["100.64.0.1/32".parse().unwrap()]))
            .await
            .unwrap();
        let handle = Handle { commands };
        let mut stream = tokio::time::timeout(
            Duration::from_secs(5),
            handle.connect("100.64.0.2:80".parse().unwrap()),
        )
        .await
        .expect("connect timed out")
        .unwrap();
        for round in 0..2 {
            let message = format!("hello {round}");
            stream.write_all(message.as_bytes()).await.unwrap();
            let mut reply = vec![0; message.len()];
            tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut reply))
                .await
                .expect("echo timed out")
                .unwrap();
            assert_eq!(reply, message.as_bytes());
            // Idle past smoltcp's delayed timers: the next round must still
            // be carried although nothing ticks the stack in between.
            tokio::time::sleep(Duration::from_millis(1200)).await;
        }
        let peer: IpAddr = "100.64.0.2".parse().unwrap();
        assert_eq!(*open_rx.borrow_and_update(), vec![peer]);
        // Once closed, the peer no longer counts as in use.
        drop(stream);
        tokio::time::timeout(
            Duration::from_secs(5),
            open_rx.wait_for(|open| open.is_empty()),
        )
        .await
        .expect("closed connection still listed")
        .unwrap();
        stop.cancel();
    }
}
