use anyhow::{Context, Result, ensure};
use async_trait::async_trait;
use clyntis_config::network::NetworkInfo;
use clyntis_core::{Core, Running};
use clyntis_platform::{PacketIo, PlatformHooks, SystemTunAddrs, TrySendPacket};
use std::{
    cell::Cell,
    ffi::c_void,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    thread::JoinHandle,
    time::{Duration, Instant},
};
use tokio::sync::{Notify as TokioNotify, mpsc};

type Protect = unsafe extern "C" fn(*mut c_void, u64) -> i32;
type Notify = unsafe extern "C" fn(*mut c_void);
#[repr(C)]
#[derive(Clone, Copy)]
pub struct MetaHooksV1 {
    pub size: u32,
    pub version: u32,
    pub context: *mut c_void,
    pub protect_socket: Option<Protect>,
    pub packet_ready: Option<Notify>,
}
#[derive(Clone, Debug)]
pub(crate) struct HostHooks {
    context: usize,
    protect: Option<Protect>,
    notify: Option<Notify>,
    pub(crate) gate: Arc<std::sync::RwLock<bool>>,
}
impl Default for HostHooks {
    fn default() -> Self {
        Self {
            context: 0,
            protect: None,
            notify: None,
            gate: Arc::new(std::sync::RwLock::new(true)),
        }
    }
}
impl HostHooks {
    pub(crate) fn new(hooks: MetaHooksV1) -> Result<Self> {
        ensure!(
            hooks.version == 1 && hooks.size as usize == std::mem::size_of::<MetaHooksV1>(),
            "unsupported host hooks version/size"
        );
        Ok(Self {
            context: hooks.context as usize,
            protect: hooks.protect_socket,
            notify: hooks.packet_ready,
            gate: Arc::new(std::sync::RwLock::new(true)),
        })
    }
}
thread_local! { static CALLBACK: Cell<bool> = const { Cell::new(false) }; }
pub(crate) fn check_lifecycle() -> Result<()> {
    ensure!(
        !CALLBACK.with(Cell::get),
        "lifecycle calls cannot reenter from host callbacks"
    );
    Ok(())
}
struct Scope(bool);
impl Scope {
    fn enter() -> Self {
        Self(CALLBACK.with(|flag| flag.replace(true)))
    }
}
impl Drop for Scope {
    fn drop(&mut self) {
        CALLBACK.with(|flag| flag.set(self.0));
    }
}
impl PlatformHooks for HostHooks {
    fn protect_socket(&self, socket: &socket2::Socket) -> Result<()> {
        let Some(callback) = self.protect else {
            return Ok(());
        };
        let active = self.gate.read().unwrap();
        if !*active {
            anyhow::bail!("core shutting down");
        }
        #[cfg(windows)]
        let raw = {
            use std::os::windows::io::AsRawSocket;
            socket.as_raw_socket()
        };
        #[cfg(unix)]
        let raw = {
            use std::os::fd::AsRawFd;
            socket.as_raw_fd() as u64
        };
        let _scope = Scope::enter();
        // The host borrows this socket and keeps context live until shutdown.
        ensure!(
            unsafe { callback(self.context as *mut c_void, raw) } == 0,
            "host rejected socket protection"
        );
        Ok(())
    }
}
const PACKET_POOL_CAP: usize = 512;
const PACKET_BUF_DEFAULT_CAP: usize = 2048;
const PACKET_BUF_MAX_CAP: usize = 4096;

#[derive(Default)]
pub(crate) struct PacketPool {
    buffers: Mutex<Vec<Vec<u8>>>,
}

impl PacketPool {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self {
            buffers: Mutex::new(Vec::new()),
        })
    }

    pub(crate) fn take(&self, min_len: usize) -> Vec<u8> {
        let mut buf = self
            .buffers
            .lock()
            .unwrap()
            .pop()
            .unwrap_or_else(|| Vec::with_capacity(min_len.max(PACKET_BUF_DEFAULT_CAP)));
        buf.clear();
        if buf.capacity() < min_len {
            buf.reserve(min_len);
        }
        buf
    }

    pub(crate) fn recycle(&self, mut buf: Vec<u8>) {
        if buf.capacity() > PACKET_BUF_MAX_CAP {
            return;
        }
        let mut pool = self.buffers.lock().unwrap();
        if pool.len() < PACKET_POOL_CAP {
            buf.clear();
            pool.push(buf);
        }
    }
}

struct HostPackets {
    input: tokio::sync::Mutex<mpsc::Receiver<Vec<u8>>>,
    output: mpsc::Sender<Vec<u8>>,
    hooks: HostHooks,
    wake: Arc<PacketWake>,
    inbound_pool: Arc<PacketPool>,
    outbound_pool: Arc<PacketPool>,
    progress: Arc<PacketProgress>,
}

struct PacketProgress {
    started: Instant,
    last_input_ms: AtomicU64,
    last_output_ms: AtomicU64,
}
impl PacketProgress {
    fn elapsed_ms(&self) -> u64 {
        u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX - 1)
    }

    fn age_ms(&self, timestamp: &AtomicU64) -> u64 {
        let timestamp = timestamp.load(Ordering::Relaxed);
        if timestamp == u64::MAX {
            timestamp
        } else {
            self.elapsed_ms().saturating_sub(timestamp)
        }
    }
}

/// Coalesces packet_ready: after one notification the host drains until
/// META_WOULD_BLOCK, and only a packet queued after that notifies again.
/// Notifying every packet queued one drain task per packet on iOS.
#[derive(Default)]
pub(crate) struct PacketWake(AtomicBool);
impl PacketWake {
    /// A packet was queued: whether to notify the host.
    pub(crate) fn queued(&self) -> bool {
        !self.0.swap(true, Ordering::AcqRel)
    }
    /// The host found the queue empty. The caller must check the queue once
    /// more afterwards: a packet queued just before saw the flag still set
    /// and did not notify. The swap (not a store) synchronizes with that
    /// sender, so its packet is visible to the check.
    pub(crate) fn emptied(&self) {
        self.0.swap(false, Ordering::AcqRel);
    }
    /// The check after `emptied` found a packet: the host is still draining.
    pub(crate) fn draining(&self) {
        self.0.store(true, Ordering::Release);
    }
}
impl HostPackets {
    fn notify_output(&self) {
        self.progress
            .last_output_ms
            .store(self.progress.elapsed_ms(), Ordering::Relaxed);
        if !self.wake.queued() {
            return;
        }
        if let Some(notify) = self.hooks.notify {
            let active = self.hooks.gate.read().unwrap();
            if *active {
                let _scope = Scope::enter();
                // The nonblocking packet reader may be called from this notification.
                unsafe {
                    notify(self.hooks.context as *mut c_void);
                }
            }
        }
    }
}

#[async_trait]
impl PacketIo for HostPackets {
    async fn recv(&self, packet: &mut [u8]) -> Result<usize> {
        let bytes = self
            .input
            .lock()
            .await
            .recv()
            .await
            .context("host packet channel closed")?;
        self.progress
            .last_input_ms
            .store(self.progress.elapsed_ms(), Ordering::Relaxed);
        let len = bytes.len();
        if len > packet.len() {
            self.inbound_pool.recycle(bytes);
            anyhow::bail!("host packet buffer too small");
        }
        packet[..len].copy_from_slice(&bytes);
        self.inbound_pool.recycle(bytes);
        Ok(len)
    }
    async fn send(&self, packet: &[u8]) -> Result<()> {
        let mut buf = self.outbound_pool.take(packet.len());
        buf.extend_from_slice(packet);
        if let Err(err) = self.output.send(buf).await {
            self.outbound_pool.recycle(err.0);
            anyhow::bail!("packet channel closed");
        }
        self.notify_output();
        Ok(())
    }
    // On Apple hosted tunnels (iOS / macOS NetworkExtension), bind the native
    // listener to the utun interface index (IP_BOUND_IF / IPV6_BOUND_IF) once
    // setTunnelNetworkSettings has assigned 198.18.0.2. Non-Apple or
    // unconfigured hosts return None in production to avoid opening an unbound
    // wildcard listener, falling back cleanly to userspace smoltcp.
    fn system_tun_addrs(&self) -> Option<SystemTunAddrs> {
        #[cfg(target_vendor = "apple")]
        let tun_index =
            clyntis_platform::find_interface_index_for_ipv4(std::net::Ipv4Addr::new(198, 18, 0, 2));
        #[cfg(not(target_vendor = "apple"))]
        let tun_index = None;

        #[cfg(not(test))]
        let tun_index = Some(tun_index?);

        Some(SystemTunAddrs {
            local_v4: std::net::Ipv4Addr::new(198, 18, 0, 2),
            peer_v4: std::net::Ipv4Addr::new(198, 18, 0, 1),
            local_v6: "fdfe:dcba:9876::2".parse().unwrap(),
            peer_v6: "fdfe:dcba:9876::1".parse().unwrap(),
            tun_index,
            tun_name: None,
            bind_unspecified: true,
            verify_return_path: true,
            loopback_test: false,
        })
    }
    async fn recv_many(
        &self,
        out: &mut Vec<Vec<u8>>,
        max_packets: usize,
        _mtu_hint: usize,
    ) -> Result<()> {
        let limit = max_packets.max(1);
        let mut rx = self.input.lock().await;
        let first = rx.recv().await.context("host packet channel closed")?;
        out.push(first);
        while out.len() < limit {
            match rx.try_recv() {
                Ok(packet) => out.push(packet),
                Err(_) => break,
            }
        }
        self.progress
            .last_input_ms
            .store(self.progress.elapsed_ms(), Ordering::Relaxed);
        Ok(())
    }
    fn recycle_recv_buffer(&self, buf: Vec<u8>) {
        self.inbound_pool.recycle(buf);
    }
    fn try_send_owned(&self, packet: Vec<u8>) -> Result<TrySendPacket> {
        match self.output.try_send(packet) {
            Ok(()) => {
                self.notify_output();
                Ok(TrySendPacket::Sent(None))
            }
            Err(mpsc::error::TrySendError::Full(pkt)) => Ok(TrySendPacket::Full(pkt)),
            Err(mpsc::error::TrySendError::Closed(pkt)) => Ok(TrySendPacket::Closed(pkt)),
        }
    }
    async fn send_owned(&self, packet: Vec<u8>) -> Result<Option<Vec<u8>>> {
        if let Err(err) = self.output.send(packet).await {
            self.outbound_pool.recycle(err.0);
            anyhow::bail!("packet channel closed");
        }
        self.notify_output();
        Ok(None)
    }
    async fn send_many_owned(&self, packets: &mut [Option<Vec<u8>>]) -> Result<()> {
        let mut queued = 0usize;
        for slot in packets.iter_mut() {
            let Some(packet) = slot.take() else {
                continue;
            };
            match self.output.try_send(packet) {
                Ok(()) => {
                    queued += 1;
                }
                Err(mpsc::error::TrySendError::Full(pkt)) => {
                    // Flush any already-queued packets so the host wakes and drains
                    // before we await channel capacity (prevents deadlock).
                    if queued > 0 {
                        self.notify_output();
                        queued = 0;
                    }
                    if let Err(err) = self.output.send(pkt).await {
                        self.outbound_pool.recycle(err.0);
                        anyhow::bail!("packet channel closed");
                    }
                    queued += 1;
                }
                Err(mpsc::error::TrySendError::Closed(pkt)) => {
                    if queued > 0 {
                        self.notify_output();
                    }
                    *slot = Some(pkt);
                    anyhow::bail!("packet channel closed");
                }
            }
        }
        if queued > 0 {
            self.notify_output();
        }
        Ok(())
    }
}
pub(crate) struct PacketsOut {
    pub(crate) receiver: mpsc::Receiver<Vec<u8>>,
    pub(crate) pending: Option<Vec<u8>>,
    pub(crate) wake: Arc<PacketWake>,
    pub(crate) pool: Arc<PacketPool>,
}
impl PacketsOut {
    /// Makes `pending` the next packet; false when the queue is empty, which
    /// re-arms packet_ready.
    pub(crate) fn fill(&mut self) -> Result<bool> {
        if self.pending.is_some() {
            return Ok(true);
        }
        let packet = match self.receiver.try_recv() {
            Ok(packet) => packet,
            Err(mpsc::error::TryRecvError::Empty) => {
                #[cfg(test)]
                if wake_tests::WIDEN_RACE.load(Ordering::Relaxed) {
                    std::thread::sleep(Duration::from_micros(50));
                }
                // Re-arm, then look again: a packet queued while the flag
                // was still set did not notify.
                self.wake.emptied();
                match self.receiver.try_recv() {
                    Ok(packet) => {
                        self.wake.draining();
                        packet
                    }
                    Err(mpsc::error::TryRecvError::Empty) => return Ok(false),
                    Err(_) => anyhow::bail!("packet channel closed"),
                }
            }
            Err(_) => anyhow::bail!("packet channel closed"),
        };
        self.pending = Some(packet);
        Ok(true)
    }
}
enum Command {
    Start(std::sync::mpsc::SyncSender<Result<(), String>>),
    Probe(
        String,
        u64,
        std::sync::mpsc::SyncSender<Result<u64, String>>,
    ),
    TestRoute(
        clyntis_protocol::Target,
        String,
        std::sync::mpsc::SyncSender<Result<clyntis_core::RouteTest, String>>,
    ),
    DnsLeakTest(std::sync::mpsc::SyncSender<Result<clyntis_core::DnsLeakTest, String>>),
    #[cfg(target_os = "android")]
    SetFd(
        std::os::fd::OwnedFd,
        std::sync::mpsc::SyncSender<Result<(), String>>,
    ),
}
#[derive(Default)]
struct NetworkUpdate {
    info: Option<NetworkInfo>,
    reconnect: bool,
    wake: bool,
}

struct NetworkUpdates {
    pending: Mutex<NetworkUpdate>,
    ready: TokioNotify,
    applying_since_ms: AtomicU64,
}

impl NetworkUpdates {
    fn has_pending(&self) -> bool {
        let pending = self.pending.lock().unwrap();
        pending.info.is_some() || pending.reconnect || pending.wake
    }

    fn submit(&self, info: Option<NetworkInfo>, reconnect: bool) {
        let mut pending = self.pending.lock().unwrap();
        if info.is_some() {
            pending.info = info;
        }
        pending.reconnect |= reconnect;
        drop(pending);
        self.ready.notify_one();
    }

    fn submit_wake(&self) {
        let mut pending = self.pending.lock().unwrap();
        pending.wake = true;
        drop(pending);
        self.ready.notify_one();
    }

    async fn apply(&self, core: &Core, progress: &PacketProgress) {
        // Take the pending update before touching the core. A slow application
        // must never hold up the host submitting the next path.
        let NetworkUpdate {
            info,
            reconnect,
            wake,
        } = std::mem::take(&mut *self.pending.lock().unwrap());
        if info.is_none() && !reconnect && !wake {
            return;
        }
        let started = progress.elapsed_ms();
        self.applying_since_ms.store(started, Ordering::Relaxed);
        tracing::info!(reconnect, wake, "applying host network update");
        if let Some(info) = info
            && let Err(error) = core.set_network(info)
        {
            tracing::warn!(%error, "could not apply host network policy");
        }
        if reconnect {
            core.network_changed().await;
        } else if wake {
            core.wake_idle_pools().await;
        }
        self.applying_since_ms.store(u64::MAX, Ordering::Relaxed);
        tracing::info!(
            elapsed_ms = progress.elapsed_ms().saturating_sub(started),
            "host network update finished"
        );
    }
}

pub(crate) struct Handle {
    pub(crate) core: Arc<Core>,
    commands: mpsc::Sender<Command>,
    network: Arc<NetworkUpdates>,
    worker: Mutex<Option<JoinHandle<()>>>,
    done_rx: Mutex<Option<std::sync::mpsc::Receiver<()>>>,
    hooks_gate: Arc<std::sync::RwLock<bool>>,
    pub(crate) packet_input: Option<mpsc::Sender<Vec<u8>>>,
    pub(crate) inbound_pool: Arc<PacketPool>,
    pub(crate) packet_output: Mutex<PacketsOut>,
    progress: Arc<PacketProgress>,
    packet_queue_enabled: Arc<AtomicBool>,
    pub(crate) cached_groups_json: String,
    pub(crate) cached_proxies_json: String,
}

fn build_runtime(is_ios: bool) -> Result<tokio::runtime::Runtime> {
    let mut builder = tokio::runtime::Builder::new_multi_thread();
    builder.worker_threads(3).enable_all();
    if is_ios {
        // Cap blocking-pool stack spikes in the ~50 MiB iOS PacketTunnel extension.
        builder
            .max_blocking_threads(8)
            .thread_keep_alive(Duration::from_secs(5));
    }
    Ok(builder.build()?)
}

impl Handle {
    pub(crate) fn new(id: u64, config: clyntis_config::Config, hooks: HostHooks) -> Result<Self> {
        #[cfg(target_os = "android")]
        ensure!(
            hooks.protect.is_some(),
            "Android host must provide socket protection"
        );
        let core = Core::new(config, Arc::new(hooks.clone()))?;
        let (groups, proxies) = core.groups_and_proxies();
        let cached_groups_json = serde_json::to_string(groups)?;
        let cached_proxies_json = serde_json::to_string(proxies)?;
        let runtime = build_runtime(cfg!(target_os = "ios"))?;
        let (commands, mut receiver) = mpsc::channel::<Command>(4);
        // Network changes bypass the bounded command queue: a full queue or a
        // slow reply made the host treat a change as fatal. Changes made
        // while one is handled collapse into the next.
        let network = Arc::new(NetworkUpdates {
            pending: Mutex::default(),
            ready: TokioNotify::new(),
            applying_since_ms: AtomicU64::new(u64::MAX),
        });
        let network_updates = network.clone();
        let (input_sender, input_receiver) = mpsc::channel(256);
        let (output_sender, output_receiver) = mpsc::channel(256);
        let packet_pool = PacketPool::new();
        let inbound_pool = packet_pool.clone();
        let outbound_pool = packet_pool;
        let wake = Arc::new(PacketWake::default());
        let progress = Arc::new(PacketProgress {
            started: Instant::now(),
            last_input_ms: AtomicU64::new(u64::MAX),
            last_output_ms: AtomicU64::new(u64::MAX),
        });
        let worker_progress = progress.clone();
        let packet_input = core.config.tun.enable.then_some(input_sender);
        let packet_queue_enabled = Arc::new(AtomicBool::new(core.config.tun.enable));
        #[cfg(target_os = "android")]
        let queue_enabled = packet_queue_enabled.clone();
        let hooks_gate = hooks.gate.clone();
        let packets = core.config.tun.enable.then(|| {
            Arc::new(HostPackets {
                input: tokio::sync::Mutex::new(input_receiver),
                output: output_sender,
                hooks,
                wake: wake.clone(),
                inbound_pool: inbound_pool.clone(),
                outbound_pool: outbound_pool.clone(),
                progress: progress.clone(),
            }) as Arc<dyn PacketIo>
        });
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let owner = core.clone();
        let worker = std::thread::Builder::new()
            .name(format!("meta-host-{id}"))
            .spawn(move || {
                runtime.block_on(async {
                #[cfg(target_os = "android")]
                let mut packets = packets;
                let mut running: Option<Running> = None;
                let net_core = owner.clone();
                let net_updates = network_updates.clone();
                let net_progress = worker_progress.clone();
                let mut network_task = tokio::spawn(async move {
                    loop {
                        tokio::select! {
                            biased;
                            _ = net_core.stop.cancelled() => break,
                            _ = net_updates.ready.notified() => {
                                while !net_core.stop.is_cancelled() && net_updates.has_pending() {
                                    net_updates.apply(&net_core, &net_progress).await;
                                }
                            }
                        }
                    }
                });
                loop {
                    tokio::select! {
                        biased;
                        _ = owner.stop.cancelled() => break,
                        command = receiver.recv() => match command {
                            Some(Command::Start(reply)) => {
                                let result = match owner.start_with_packets(packets.clone()).await {
                                    Ok(value) => { running = Some(value); Ok(()) },
                                    Err(error) => Err(format!("{error:#}")),
                                };
                                let _ = reply.send(result);
                            },
                            // Probes run concurrently; the worker keeps serving commands.
                            Some(Command::Probe(name, timeout, reply)) => {
                                let core = owner.clone();
                                tokio::spawn(async move {
                                    let url = "https://www.gstatic.com/generate_204";
                                    let result = core
                                        .probe(&name, url, Duration::from_millis(timeout))
                                        .await
                                        .map_err(|e| format!("{e:#}"));
                                    let _ = reply.send(result);
                                });
                            },
                            // Like probes: a rule may need a DNS lookup.
                            Some(Command::TestRoute(target, network, reply)) => {
                                let core = owner.clone();
                                tokio::spawn(async move {
                                    let result = core
                                        .test_route(&target, &network)
                                        .await
                                        .map_err(|e| format!("{e:#}"));
                                    let _ = reply.send(result);
                                });
                            },
                            Some(Command::DnsLeakTest(reply)) => {
                                let core = owner.clone();
                                tokio::spawn(async move {
                                    let result = core
                                        .dns_leak_test()
                                        .await
                                        .map_err(|e| format!("{e:#}"));
                                    let _ = reply.send(result);
                                });
                            },
                            #[cfg(target_os = "android")]
                            Some(Command::SetFd(fd, reply)) => {
                                let result = if running.is_some() || !owner.config.tun.enable {
                                    Err("TUN fd must be set before start with tun.enable=true".into())
                                } else {
                                    match clyntis_platform::native::NativeTun::from_owned_fd(fd) {
                                        Ok(device) => {
                                            queue_enabled.store(false, Ordering::Release);
                                            packets = Some(Arc::new(device));
                                            Ok(())
                                        },
                                        Err(error) => Err(format!("{error:#}")),
                                    }
                                };
                                let _ = reply.send(result);
                            },
                            None => break,
                        },
                    }
                }
                owner.stop.cancel();
                if tokio::time::timeout(Duration::from_millis(300), &mut network_task)
                    .await
                    .is_err()
                {
                    network_task.abort();
                }
                if let Some(running) = running {
                    let _ =
                        tokio::time::timeout(Duration::from_millis(1500), running.shutdown()).await;
                }
            });
                // Bound runtime teardown so a wedged blocking/worker task cannot block shutdown_bounded.
                runtime.shutdown_timeout(Duration::from_millis(500));
                let _ = done_tx.send(());
            })?;
        Ok(Self {
            core,
            commands,
            network,
            worker: Mutex::new(Some(worker)),
            done_rx: Mutex::new(Some(done_rx)),
            hooks_gate,
            packet_input,
            inbound_pool,
            packet_queue_enabled,
            progress,
            packet_output: Mutex::new(PacketsOut {
                receiver: output_receiver,
                pending: None,
                wake,
                pool: outbound_pool,
            }),
            cached_groups_json,
            cached_proxies_json,
        })
    }
    pub(crate) fn start(&self) -> Result<()> {
        // Startup reads only cached resources; allow time to parse large local
        // geo files on mobile devices, without waiting for network downloads.
        self.command_within(Command::Start, Duration::from_secs(120))
    }
    pub(crate) fn check_packet_queue(&self) -> Result<()> {
        ensure!(
            self.packet_queue_enabled.load(Ordering::Acquire),
            "host packet queue unavailable: TUN is disabled or uses an Android fd"
        );
        Ok(())
    }
    pub(crate) fn packet_input_age_ms(&self) -> u64 {
        self.progress.age_ms(&self.progress.last_input_ms)
    }
    pub(crate) fn packet_output_age_ms(&self) -> u64 {
        self.progress.age_ms(&self.progress.last_output_ms)
    }
    pub(crate) fn network_apply_age_ms(&self) -> u64 {
        self.progress.age_ms(&self.network.applying_since_ms)
    }
    /// Measures `name` like the desktop's delay test; blocks the caller.
    pub(crate) fn probe(&self, name: &str, timeout_ms: u64) -> Result<u64> {
        let (reply, result) = std::sync::mpsc::sync_channel(1);
        self.commands
            .try_send(Command::Probe(name.to_owned(), timeout_ms, reply))
            .map_err(|_| anyhow::anyhow!("core worker is busy or stopped"))?;
        result
            .recv_timeout(Duration::from_millis(timeout_ms + 5_000))
            .map_err(|_| anyhow::anyhow!("core worker did not answer"))?
            .map_err(|e| anyhow::anyhow!(e))
    }
    /// Routes `target` like a new connection; blocks the caller while a rule
    /// resolves the name.
    pub(crate) fn test_route(
        &self,
        target: clyntis_protocol::Target,
        network: &str,
    ) -> Result<clyntis_core::RouteTest> {
        let (reply, result) = std::sync::mpsc::sync_channel(1);
        self.commands
            .try_send(Command::TestRoute(target, network.to_owned(), reply))
            .map_err(|_| anyhow::anyhow!("core worker is busy or stopped"))?;
        result
            .recv_timeout(Duration::from_secs(15))
            .map_err(|_| anyhow::anyhow!("core worker did not answer"))?
            .map_err(|e| anyhow::anyhow!(e))
    }
    /// The online DNS leak test; blocks the caller for up to ~30 seconds.
    pub(crate) fn dns_leak_test(&self) -> Result<clyntis_core::DnsLeakTest> {
        let (reply, result) = std::sync::mpsc::sync_channel(1);
        self.commands
            .try_send(Command::DnsLeakTest(reply))
            .map_err(|_| anyhow::anyhow!("core worker is busy or stopped"))?;
        result
            .recv_timeout(Duration::from_secs(40))
            .map_err(|_| anyhow::anyhow!("core worker did not answer"))?
            .map_err(|e| anyhow::anyhow!(e))
    }
    /// Queues a network change for the worker and returns at once; changes
    /// queued while one is handled are handled together.
    pub(crate) fn report_network(&self, info: Option<NetworkInfo>, reconnect: bool) -> Result<()> {
        check_lifecycle()?;
        ensure!(!self.core.stop.is_cancelled(), "core is stopped");
        self.network.submit(info, reconnect);
        Ok(())
    }
    /// Queues idle-pool cleanup after host wake-from-sleep and returns at once.
    pub(crate) fn wake(&self) -> Result<()> {
        check_lifecycle()?;
        ensure!(!self.core.stop.is_cancelled(), "core is stopped");
        self.network.submit_wake();
        Ok(())
    }
    #[cfg(target_os = "android")]
    pub(crate) fn set_fd(&self, fd: std::os::fd::OwnedFd) -> Result<()> {
        self.command(|reply| Command::SetFd(fd, reply))
    }
    #[cfg(target_os = "android")]
    fn command(
        &self,
        make: impl FnOnce(std::sync::mpsc::SyncSender<Result<(), String>>) -> Command,
    ) -> Result<()> {
        self.command_within(make, Duration::from_secs(30))
    }
    fn command_within(
        &self,
        make: impl FnOnce(std::sync::mpsc::SyncSender<Result<(), String>>) -> Command,
        timeout: Duration,
    ) -> Result<()> {
        check_lifecycle()?;
        ensure!(!self.core.stop.is_cancelled(), "core is stopped");
        let (reply, result) = std::sync::mpsc::sync_channel(1);
        self.commands
            .try_send(make(reply))
            .context("core command queue closed or full")?;
        match result.recv_timeout(timeout) {
            Ok(result) => result.map_err(anyhow::Error::msg),
            Err(error) => {
                self.core.stop.cancel();
                Err(error.into())
            }
        }
    }
    pub(crate) fn shutdown_bounded(&self, timeout: Option<Duration>) -> Result<bool> {
        check_lifecycle()?;
        self.core.stop.cancel();
        let mut done_rx = self.done_rx.lock().unwrap();
        let Some(rx) = done_rx.as_ref() else {
            *self.hooks_gate.write().unwrap() = false;
            return Ok(true);
        };
        let wait_result = match timeout {
            Some(duration) => rx.recv_timeout(duration).map_err(|err| match err {
                std::sync::mpsc::RecvTimeoutError::Timeout => true,
                std::sync::mpsc::RecvTimeoutError::Disconnected => false,
            }),
            None => rx.recv().map_err(|_| false),
        };
        match wait_result {
            Ok(()) | Err(false) => {
                *done_rx = None;
                drop(done_rx);
                let mut worker = self.worker.lock().unwrap();
                let join_result = worker.take().map(JoinHandle::join);
                *self.hooks_gate.write().unwrap() = false;
                if let Some(Err(_)) = join_result {
                    anyhow::bail!("core worker panicked");
                }
                Ok(true)
            }
            Err(true) => {
                *done_rx = None;
                drop(done_rx);
                *self.hooks_gate.write().unwrap() = false;
                let detached = self.worker.lock().unwrap().take();
                drop(detached);
                tracing::warn!(
                    "core worker did not exit within bounded shutdown timeout; detached"
                );
                Ok(false)
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn wedge_shutdown_for_test(
        &self,
    ) -> (
        Option<std::sync::mpsc::Receiver<()>>,
        std::sync::mpsc::Sender<()>,
    ) {
        let (tx, rx) = std::sync::mpsc::channel();
        let old = self.done_rx.lock().unwrap().replace(rx);
        (old, tx)
    }

    #[cfg(test)]
    pub(crate) fn hooks_gate_for_test(&self) -> Arc<std::sync::RwLock<bool>> {
        self.hooks_gate.clone()
    }
}
impl Drop for Handle {
    fn drop(&mut self) {
        let _ = self.shutdown_bounded(Some(Duration::from_millis(100)));
    }
}

#[cfg(test)]
mod wake_tests {
    use super::*;

    /// Pauses `fill` between finding the queue empty and re-arming, so a
    /// packet arrives in that window: the case that loses a wakeup.
    pub(super) static WIDEN_RACE: AtomicBool = AtomicBool::new(false);

    /// Short bursts from a sender while the host drains only when notified:
    /// the last packet of each burst lands near the re-arm. Every burst must
    /// arrive (no lost wakeup), with fewer notifications than packets.
    #[test]
    fn coalesced_notifications_never_lose_the_last_packet() {
        const ROUNDS: usize = 300;
        const BURST: usize = 3;
        WIDEN_RACE.store(true, Ordering::Relaxed);
        let (sender, receiver) = mpsc::channel::<Vec<u8>>(256);
        let wake = Arc::new(PacketWake::default());
        let mut queue = PacketsOut {
            receiver,
            pending: None,
            wake: wake.clone(),
            pool: PacketPool::new(),
        };
        let (notify, notified) = std::sync::mpsc::channel::<()>();
        let (next, rounds) = std::sync::mpsc::channel::<()>();
        let producer = std::thread::spawn(move || {
            for _ in 0..ROUNDS {
                for _ in 0..BURST {
                    sender.blocking_send(vec![0]).unwrap();
                    if wake.queued() {
                        notify.send(()).unwrap();
                    }
                }
                if rounds.recv().is_err() {
                    return;
                }
            }
        });
        let mut notifications = 0;
        for round in 0..ROUNDS {
            let mut received = 0;
            while received < BURST {
                notified
                    .recv_timeout(Duration::from_secs(2))
                    .unwrap_or_else(|_| panic!("lost a wakeup in round {round}"));
                notifications += 1;
                // What meta_read_packet_v1 does for the host: drain to empty.
                while queue.fill().unwrap() {
                    queue.pending.take();
                    received += 1;
                }
            }
            next.send(()).unwrap();
        }
        WIDEN_RACE.store(false, Ordering::Relaxed);
        producer.join().unwrap();
        assert!(
            notifications < ROUNDS * BURST,
            "{notifications} notifications"
        );
    }

    #[test]
    fn packet_pool_recycles_and_bounds_buffers() {
        let pool = PacketPool::new();
        let buf = pool.take(128);
        assert!(buf.capacity() >= PACKET_BUF_DEFAULT_CAP);
        assert!(buf.is_empty());
        let ptr = buf.as_ptr();
        pool.recycle(buf);

        let reused = pool.take(64);
        assert_eq!(reused.as_ptr(), ptr);
        pool.recycle(reused);

        // Oversized buffers (> 4096 B) are dropped rather than retained.
        let huge = Vec::with_capacity(PACKET_BUF_MAX_CAP + 1);
        pool.recycle(huge);
        assert_eq!(pool.buffers.lock().unwrap().len(), 1);

        // Pool size is capped at PACKET_POOL_CAP (256).
        for _ in 0..(PACKET_POOL_CAP + 32) {
            pool.recycle(Vec::with_capacity(PACKET_BUF_DEFAULT_CAP));
        }
        assert_eq!(pool.buffers.lock().unwrap().len(), PACKET_POOL_CAP);
    }

    #[test]
    fn runtime_builder_succeeds_for_ios_and_non_ios() {
        for is_ios in [false, true] {
            let rt = build_runtime(is_ios).unwrap();
            let val = rt.block_on(async { tokio::task::spawn_blocking(|| 42).await.unwrap() });
            assert_eq!(val, 42);
        }
    }

    #[tokio::test]
    async fn send_many_owned_coalesces_notifications_and_handles_backpressure() {
        struct NotifyCtx {
            count: std::sync::atomic::AtomicUsize,
            waker: tokio::sync::Notify,
        }
        unsafe extern "C" fn on_notify(ctx: *mut c_void) {
            let ctx = unsafe { &*(ctx as *const NotifyCtx) };
            ctx.count.fetch_add(1, Ordering::Relaxed);
            ctx.waker.notify_one();
        }

        let ctx = Box::new(NotifyCtx {
            count: std::sync::atomic::AtomicUsize::new(0),
            waker: tokio::sync::Notify::new(),
        });
        let (_in_tx, in_rx) = mpsc::channel(4);
        let (out_tx, mut out_rx) = mpsc::channel(4);
        let wake = Arc::new(PacketWake::default());
        let io = HostPackets {
            input: tokio::sync::Mutex::new(in_rx),
            output: out_tx,
            hooks: HostHooks {
                protect: None,
                notify: Some(on_notify),
                context: (&*ctx as *const NotifyCtx) as usize,
                gate: Arc::new(std::sync::RwLock::new(true)),
            },
            wake: wake.clone(),
            inbound_pool: PacketPool::new(),
            outbound_pool: PacketPool::new(),
            progress: Arc::new(PacketProgress {
                started: Instant::now(),
                last_input_ms: AtomicU64::new(u64::MAX),
                last_output_ms: AtomicU64::new(u64::MAX),
            }),
        };

        // 1. Batch of 3 packets with room in channel triggers exactly 1 host notification.
        let mut batch = vec![Some(vec![1]), Some(vec![2]), Some(vec![3])];
        io.send_many_owned(&mut batch).await.unwrap();
        assert!(batch.iter().all(Option::is_none));
        assert_eq!(ctx.count.load(Ordering::Relaxed), 1);
        for expected in [1u8, 2, 3] {
            assert_eq!(out_rx.recv().await.unwrap(), vec![expected]);
        }
        wake.emptied();

        // 2. Backpressure: channel capacity is 4, sending 6 packets flushes and awaits
        // without deadlocking when a consumer drains on notify.
        let consumer = tokio::spawn(async move {
            let mut got = Vec::new();
            while got.len() < 6 {
                while let Ok(pkt) = out_rx.try_recv() {
                    got.push(pkt[0]);
                }
                if got.len() < 6 {
                    tokio::task::yield_now().await;
                }
            }
            got
        });
        let mut big_batch = (10u8..16).map(|b| Some(vec![b])).collect::<Vec<_>>();
        tokio::time::timeout(Duration::from_secs(2), io.send_many_owned(&mut big_batch))
            .await
            .unwrap()
            .unwrap();
        assert!(big_batch.iter().all(Option::is_none));
        assert_eq!(consumer.await.unwrap(), vec![10, 11, 12, 13, 14, 15]);
    }

    #[test]
    fn handle_shutdown_bounded_completes_within_timeout() {
        let yaml = b"mixed-port: 0\nlog-level: info\nmode: rule\nproxies:\n  - {name: P1, type: vless, server: 1.2.3.4, port: 443, uuid: 11111111-1111-1111-1111-111111111111}\nproxy-groups:\n  - {name: Auto, type: select, proxies: [P1, DIRECT]}\nrules:\n  - MATCH,Auto\n";
        let config = clyntis_config::Config::parse(yaml).unwrap();
        let handle = Handle::new(999_001, config, HostHooks::default()).unwrap();
        handle.start().unwrap();
        let started = Instant::now();
        let joined = handle
            .shutdown_bounded(Some(Duration::from_secs(3)))
            .unwrap();
        assert!(joined, "shutdown_bounded should join cleanly");
        assert!(started.elapsed() < Duration::from_secs(3));
    }
}
