//! XUDP over VLESS command 3, including multiplexing unrelated UDP flows on one
//! physical stream.
use crate::{BoxStream, Datagram, Target, vless};
use anyhow::{Result, ensure};
use async_trait::async_trait;
use std::{
    collections::{HashMap, HashSet},
    io,
    sync::{
        Arc, Mutex as StdMutex, Weak,
        atomic::{AtomicBool, AtomicU16, AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::sync::{Mutex, mpsc};
use tokio_util::sync::CancellationToken;

const SESSION_ID: u16 = 0;
const NEW: u8 = 1;
const KEEP: u8 = 2;
const END: u8 = 3;
const KEEPALIVE: u8 = 4;
const DATA: u8 = 1;
const ERROR: u8 = 2;
const UDP: u8 = 2;
const MAX_METADATA: usize = 512;
const MAX_PAYLOAD: usize = 65507;
/// Everything a closing session may spend telling the peer (END): waiting for
/// the shared writer, writing and flushing. Past it the peer's own idle
/// timeout ends the session; the stream is not held for a stalled peer.
/// Tune against weak networks before shortening it.
const END_DEADLINE: Duration = Duration::from_secs(10);
/// END frames waiting or being written at once. Closes beyond it skip the
/// frame rather than queue without bound behind a stalled writer.
const MAX_PENDING_ENDS: usize = 32;
/// Maximum concurrent UDP sessions multiplexed on one physical XUDP stream.
pub const MAX_SESSIONS_PER_MUX: usize = 128;
/// Default cumulative session reuse cap per physical XUDP stream (`MaxReuseTimes`,
/// matching Xray-core PR #4231) before rotating to a fresh TCP connection.
pub const DEFAULT_MAX_REUSE_TIMES: usize = 1024;
/// Idle write interval after which an active multiplexer emits a `KEEPALIVE`
/// frame (`status = 0x04`) so NATs and server `connIdle` timers do not drop it.
pub const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(30);

struct Writer {
    stream: WriteHalf<BoxStream>,
    first: bool,
    usable: bool,
    buf: Vec<u8>,
}

struct Reader {
    stream: ReadHalf<BoxStream>,
    usable: bool,
}

pub struct Session {
    target: Target,
    reader: Mutex<Reader>,
    writer: Mutex<Writer>,
}

impl Session {
    pub fn new(stream: BoxStream, target: Target) -> Self {
        let (reader, writer) = tokio::io::split(stream);
        Self {
            target,
            reader: Mutex::new(Reader {
                stream: reader,
                usable: true,
            }),
            writer: Mutex::new(Writer {
                stream: writer,
                first: true,
                usable: true,
                buf: Vec::new(),
            }),
        }
    }
}

type RoutedPacket = std::result::Result<(Target, Vec<u8>), String>;

#[derive(Clone)]
struct Route {
    target: Target,
    sender: mpsc::Sender<RoutedPacket>,
    closed: Arc<AtomicBool>,
}

struct MuxWriter {
    stream: WriteHalf<BoxStream>,
    buf: Vec<u8>,
}

#[derive(Default)]
struct Routes {
    active: HashMap<u16, Route>,
    closing: HashSet<u16>,
}

struct Shared {
    writer: Mutex<MuxWriter>,
    routes: StdMutex<Routes>,
    next_id: AtomicU16,
    max_sessions: usize,
    max_reuse_times: usize,
    total_sessions: AtomicUsize,
    alive: AtomicBool,
    /// Cancelled when the stream fails or the last owner leaves: pending END
    /// frames stop and release the stream.
    closed: CancellationToken,
    pending_ends: AtomicUsize,
    pending_writes: AtomicUsize,
    needs_flush: AtomicBool,
    last_activity: StdMutex<tokio::time::Instant>,
}

/// One physical VLESS command-3 stream shared by independent UDP flows.
pub struct Multiplexer {
    shared: Arc<Shared>,
    reader: tokio::task::AbortHandle,
    keepalive: tokio::task::AbortHandle,
}

impl Multiplexer {
    pub fn new(stream: BoxStream) -> Arc<Self> {
        Self::with_limits(stream, MAX_SESSIONS_PER_MUX, DEFAULT_MAX_REUSE_TIMES)
    }

    pub fn with_max_sessions(stream: BoxStream, max_sessions: usize) -> Arc<Self> {
        Self::with_limits(stream, max_sessions, DEFAULT_MAX_REUSE_TIMES)
    }

    pub fn with_limits(
        stream: BoxStream,
        max_sessions: usize,
        max_reuse_times: usize,
    ) -> Arc<Self> {
        let (reader, writer) = tokio::io::split(stream);
        let shared = Arc::new(Shared {
            writer: Mutex::new(MuxWriter {
                stream: writer,
                buf: Vec::new(),
            }),
            routes: StdMutex::new(Routes::default()),
            next_id: AtomicU16::new(1),
            max_sessions: max_sessions.max(1),
            max_reuse_times,
            total_sessions: AtomicUsize::new(0),
            alive: AtomicBool::new(true),
            closed: CancellationToken::new(),
            pending_ends: AtomicUsize::new(0),
            pending_writes: AtomicUsize::new(0),
            needs_flush: AtomicBool::new(false),
            last_activity: StdMutex::new(tokio::time::Instant::now()),
        });
        let reader = tokio::spawn(read_multiplexed(reader, Arc::downgrade(&shared))).abort_handle();
        let keepalive = tokio::spawn(keepalive_loop(Arc::downgrade(&shared))).abort_handle();
        Arc::new(Self {
            shared,
            reader,
            keepalive,
        })
    }

    pub fn is_alive(&self) -> bool {
        self.shared.alive.load(Ordering::Acquire)
    }

    pub fn active_sessions(&self) -> usize {
        self.shared
            .routes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .active
            .len()
    }

    pub fn total_sessions(&self) -> usize {
        self.shared.total_sessions.load(Ordering::Acquire)
    }

    pub fn is_at_capacity(&self) -> bool {
        self.active_sessions() >= self.shared.max_sessions
            || (self.shared.max_reuse_times > 0
                && self.total_sessions() >= self.shared.max_reuse_times)
    }

    pub fn close(&self) {
        self.reader.abort();
        self.keepalive.abort();
        fail_multiplexer(&self.shared, "XUDP multiplexer closed");
    }

    pub fn session(
        self: &Arc<Self>,
        target: Target,
        global_id: Option<[u8; 8]>,
    ) -> Result<MuxSession> {
        ensure!(self.is_alive(), "XUDP multiplexer is closed");
        let (sender, receiver) = mpsc::channel(64);
        let mut routes = self.shared.routes.lock().unwrap_or_else(|e| e.into_inner());
        ensure!(self.is_alive(), "XUDP multiplexer is closed");
        ensure!(
            routes.active.len() < self.shared.max_sessions,
            "XUDP multiplexer session capacity reached ({})",
            self.shared.max_sessions
        );
        let reused = self.shared.total_sessions.load(Ordering::Acquire);
        ensure!(
            self.shared.max_reuse_times == 0 || reused < self.shared.max_reuse_times,
            "XUDP multiplexer max reuse times reached ({})",
            self.shared.max_reuse_times
        );
        let id = (0..=u16::MAX)
            .find_map(|_| {
                let id = self.shared.next_id.fetch_add(1, Ordering::Relaxed);
                (id != 0 && !routes.active.contains_key(&id) && !routes.closing.contains(&id))
                    .then_some(id)
            })
            .ok_or_else(|| anyhow::anyhow!("XUDP session ID space exhausted"))?;
        self.shared.total_sessions.fetch_add(1, Ordering::Release);
        let closed = Arc::new(AtomicBool::new(false));
        routes.active.insert(
            id,
            Route {
                target: target.clone(),
                sender,
                closed: Arc::clone(&closed),
            },
        );
        drop(routes);
        Ok(MuxSession {
            mux: self.clone(),
            id,
            global_id,
            closed,
            send: Mutex::new(MuxSendState {
                first: true,
                usable: true,
                last_target: None,
            }),
            receiver: Mutex::new(receiver),
        })
    }
}

impl Drop for Multiplexer {
    fn drop(&mut self) {
        self.reader.abort();
        self.keepalive.abort();
        fail_multiplexer(&self.shared, "XUDP multiplexer dropped");
    }
}

/// Manages multiple [`Multiplexer`] streams for a proxy endpoint so a new
/// stream is opened once existing multiplexers reach [`MAX_SESSIONS_PER_MUX`].
#[derive(Default)]
pub struct MuxPool {
    streams: Vec<Weak<Multiplexer>>,
}

impl MuxPool {
    pub fn new() -> Self {
        Self::default()
    }

    /// Prunes closed multiplexers and returns an alive multiplexer with spare
    /// session capacity, if one exists.
    pub fn get_available(&mut self) -> Option<Arc<Multiplexer>> {
        self.streams
            .retain(|weak| weak.upgrade().is_some_and(|mux| mux.is_alive()));
        self.streams
            .iter()
            .filter_map(Weak::upgrade)
            .find(|mux| mux.is_alive() && !mux.is_at_capacity())
    }

    /// Registers a newly dialed multiplexer in the pool.
    pub fn insert(&mut self, mux: &Arc<Multiplexer>) {
        self.streams.push(Arc::downgrade(mux));
    }

    /// Closes and clears every live multiplexer tracked by this pool.
    pub fn close_all(&mut self) {
        for mux in self.streams.drain(..).filter_map(|w| w.upgrade()) {
            mux.close();
        }
    }
}

struct MuxSendState {
    first: bool,
    usable: bool,
    last_target: Option<Target>,
}

pub struct MuxSession {
    mux: Arc<Multiplexer>,
    id: u16,
    global_id: Option<[u8; 8]>,
    closed: Arc<AtomicBool>,
    send: Mutex<MuxSendState>,
    receiver: Mutex<mpsc::Receiver<RoutedPacket>>,
}

struct WriteAttempt {
    shared: Arc<Shared>,
    committed: bool,
}

impl Drop for WriteAttempt {
    fn drop(&mut self) {
        if !self.committed {
            fail_multiplexer(&self.shared, "XUDP write interrupted");
        }
    }
}

fn fail_multiplexer(shared: &Shared, message: &str) {
    shared.closed.cancel();
    if !shared.alive.swap(false, Ordering::AcqRel) {
        return;
    }
    let active = {
        let mut routes = shared.routes.lock().unwrap_or_else(|e| e.into_inner());
        routes.closing.clear();
        std::mem::take(&mut routes.active)
    };
    for route in active.into_values() {
        route.closed.store(true, Ordering::Release);
        let _ = route.sender.try_send(Err(message.to_owned()));
    }
}

struct MuxMetadata {
    id: u16,
    status: u8,
    data: bool,
    error: bool,
    target: Option<Target>,
}

fn multiplexed_metadata(bytes: &[u8]) -> Result<MuxMetadata> {
    ensure!(
        (4..=MAX_METADATA).contains(&bytes.len()),
        "invalid XUDP metadata length"
    );
    let id = u16::from_be_bytes([bytes[0], bytes[1]]);
    let status = bytes[2];
    let flags = bytes[3];
    ensure!(flags & !(DATA | ERROR) == 0, "invalid XUDP options");
    ensure!(
        matches!(status, KEEP | END | KEEPALIVE),
        "unexpected XUDP frame status"
    );
    let target = if bytes.len() == 4 {
        None
    } else {
        ensure!(status == KEEP && bytes[4] == UDP, "invalid XUDP network");
        let (target, consumed) = vless::decode_address(&bytes[5..])?;
        ensure!(consumed + 5 == bytes.len(), "trailing XUDP metadata");
        Some(target)
    };
    ensure!(
        status != KEEPALIVE || flags == 0,
        "XUDP keepalive cannot carry data"
    );
    Ok(MuxMetadata {
        id,
        status,
        data: flags & DATA != 0,
        error: flags & ERROR != 0,
        target,
    })
}

async fn read_multiplexed(mut reader: ReadHalf<BoxStream>, shared: Weak<Shared>) {
    let result = async {
        let mut header = [0u8; MAX_METADATA];
        loop {
            let length = reader.read_u16().await? as usize;
            ensure!(
                (4..=MAX_METADATA).contains(&length),
                "invalid XUDP metadata length"
            );
            reader.read_exact(&mut header[..length]).await?;
            let metadata = multiplexed_metadata(&header[..length])?;
            let payload = if metadata.data {
                let length = reader.read_u16().await? as usize;
                ensure!(length <= MAX_PAYLOAD, "XUDP payload exceeds limit");
                let mut payload = vec![0; length];
                reader.read_exact(&mut payload).await?;
                Some(payload)
            } else {
                None
            };
            let Some(shared) = shared.upgrade() else {
                return Ok::<(), anyhow::Error>(());
            };
            if metadata.status == KEEPALIVE {
                continue;
            }
            let close_session = metadata.status == END || metadata.error;
            let route = if close_session {
                shared
                    .routes
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .active
                    .remove(&metadata.id)
            } else {
                shared
                    .routes
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .active
                    .get(&metadata.id)
                    .cloned()
            };
            let Some(route) = route else {
                continue;
            };
            if metadata.error {
                route.closed.store(true, Ordering::Release);
                let _ = route
                    .sender
                    .try_send(Err("XUDP peer rejected session".into()));
            } else if metadata.status == END {
                route.closed.store(true, Ordering::Release);
                let _ = route.sender.try_send(Err("XUDP session ended".into()));
            } else if let Some(payload) = payload {
                let target = metadata.target.unwrap_or(route.target);
                if let Err(mpsc::error::TrySendError::Full(_)) =
                    route.sender.try_send(Ok((target, payload)))
                {
                    crate::drops::XUDP_INBOX_FULL.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
    }
    .await;
    if let Some(shared) = shared.upgrade() {
        let message = result
            .err()
            .map(|error| error.to_string())
            .unwrap_or_else(|| "XUDP multiplexer closed".into());
        fail_multiplexer(&shared, &message);
    }
}

struct PendingWrite<'a> {
    shared: &'a Arc<Shared>,
    acquired: bool,
}

impl<'a> PendingWrite<'a> {
    fn enter(shared: &'a Arc<Shared>) -> Self {
        shared.pending_writes.fetch_add(1, Ordering::AcqRel);
        Self {
            shared,
            acquired: false,
        }
    }

    fn mark_acquired(mut self) {
        self.acquired = true;
    }
}

impl Drop for PendingWrite<'_> {
    fn drop(&mut self) {
        let remaining = self.shared.pending_writes.fetch_sub(1, Ordering::AcqRel) - 1;
        if !self.acquired
            && remaining == 0
            && self.shared.needs_flush.load(Ordering::Acquire)
            && self.shared.alive.load(Ordering::Acquire)
            && let Ok(handle) = tokio::runtime::Handle::try_current()
        {
            let shared = self.shared.clone();
            handle.spawn(async move {
                let mut writer = shared.writer.lock().await;
                if !shared.alive.load(Ordering::Acquire)
                    || !shared.needs_flush.load(Ordering::Acquire)
                {
                    return;
                }
                if writer.stream.flush().await.is_ok() {
                    shared.needs_flush.store(false, Ordering::Release);
                }
            });
        }
    }
}

async fn keepalive_loop(shared: Weak<Shared>) {
    let mut next_check = tokio::time::Instant::now() + KEEPALIVE_INTERVAL;
    loop {
        let (closed, deadline) = {
            let Some(shared) = shared.upgrade() else {
                return;
            };
            if !shared.alive.load(Ordering::Acquire) {
                return;
            }
            let last = *shared
                .last_activity
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            (
                shared.closed.clone(),
                (last + KEEPALIVE_INTERVAL).max(next_check),
            )
        };
        tokio::select! {
            _ = closed.cancelled() => return,
            _ = tokio::time::sleep_until(deadline) => {}
        }
        let Some(shared) = shared.upgrade() else {
            return;
        };
        if !shared.alive.load(Ordering::Acquire) {
            return;
        }
        let last = *shared
            .last_activity
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if last.elapsed() < KEEPALIVE_INTERVAL {
            next_check = last + KEEPALIVE_INTERVAL;
            continue;
        }
        let Ok(mut writer) = shared.writer.try_lock() else {
            // Another task holds the writer; defer keepalive rather than spinning.
            next_check = tokio::time::Instant::now() + KEEPALIVE_INTERVAL;
            continue;
        };
        if !shared.alive.load(Ordering::Acquire) {
            return;
        }
        let mut attempt = WriteAttempt {
            shared: shared.clone(),
            committed: false,
        };
        let frame = [0, 4, 0, 0, KEEPALIVE, 0];
        let write_result = tokio::select! {
            _ = shared.closed.cancelled() => return,
            res = tokio::time::timeout(END_DEADLINE, async {
                writer.stream.write_all(&frame).await?;
                writer.stream.flush().await
            }) => res,
        };
        match write_result {
            Ok(Ok(())) => {
                attempt.committed = true;
                shared.needs_flush.store(false, Ordering::Release);
                let now = tokio::time::Instant::now();
                *shared
                    .last_activity
                    .lock()
                    .unwrap_or_else(|e| e.into_inner()) = now;
                next_check = now + KEEPALIVE_INTERVAL;
            }
            _ => return,
        }
    }
}

#[async_trait]
impl Datagram for MuxSession {
    async fn send(&self, target: &Target, payload: &[u8]) -> Result<()> {
        ensure!(self.mux.is_alive(), "XUDP multiplexer is closed");
        ensure!(!self.closed.load(Ordering::Acquire), "XUDP session closed");
        ensure!(payload.len() <= MAX_PAYLOAD, "XUDP payload exceeds limit");
        let mut state = self.send.lock().await;
        ensure!(state.usable, "XUDP writer interrupted or closed");
        let include_addr = state.first || state.last_target.as_ref() != Some(target);
        let pending = PendingWrite::enter(&self.mux.shared);
        let mut writer = self.mux.shared.writer.lock().await;
        pending.mark_acquired();
        ensure!(self.mux.is_alive(), "XUDP multiplexer is closed");
        let w = &mut *writer;
        write_packet(
            &mut w.buf,
            self.id,
            target,
            payload,
            state.first,
            include_addr,
            self.global_id,
        )?;
        state.usable = false;
        let mut attempt = WriteAttempt {
            shared: self.mux.shared.clone(),
            committed: false,
        };
        w.stream.write_all(&w.buf).await?;
        self.mux.shared.needs_flush.store(true, Ordering::Release);
        if self.mux.shared.pending_writes.load(Ordering::Acquire) == 0 {
            w.stream.flush().await?;
            self.mux.shared.needs_flush.store(false, Ordering::Release);
        }
        attempt.committed = true;
        *self
            .mux
            .shared
            .last_activity
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = tokio::time::Instant::now();
        state.first = false;
        state.last_target = Some(target.clone());
        state.usable = true;
        Ok(())
    }

    async fn recv(&self) -> Result<(Target, Vec<u8>)> {
        let mut receiver = self.receiver.lock().await;
        match receiver.recv().await {
            Some(Ok(packet)) => Ok(packet),
            Some(Err(error)) => anyhow::bail!(error),
            None => anyhow::bail!("XUDP multiplexer closed"),
        }
    }
}

impl Drop for MuxSession {
    fn drop(&mut self) {
        let shared = self.mux.shared.clone();
        let mut routes = shared.routes.lock().unwrap_or_else(|e| e.into_inner());
        if routes.active.remove(&self.id).is_none() {
            return;
        }
        if !shared.alive.load(Ordering::Acquire) {
            return;
        }
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return;
        };
        if shared.pending_ends.fetch_add(1, Ordering::AcqRel) >= MAX_PENDING_ENDS {
            shared.pending_ends.fetch_sub(1, Ordering::AcqRel);
            tracing::debug!(
                id = self.id,
                "XUDP close frames backed up; leaving this one to the peer's idle timeout"
            );
            return;
        }
        let id = self.id;
        routes.closing.insert(id);
        drop(routes);
        handle.spawn(async move {
            let _pending = PendingEnd {
                shared: shared.clone(),
                id,
            };
            tokio::select! {
                _ = shared.closed.cancelled() => {}
                _ = tokio::time::timeout(END_DEADLINE, send_end(&shared, id)) => {}
            }
        });
    }
}

/// Counts an END frame in flight and guards `id` against reuse until its task ends.
struct PendingEnd {
    shared: Arc<Shared>,
    id: u16,
}
impl Drop for PendingEnd {
    fn drop(&mut self) {
        self.shared
            .routes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .closing
            .remove(&self.id);
        self.shared.pending_ends.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Writes END for `id`. Cancelled before the writer is ours, nothing was
/// written and the stream stays usable; cancelled after, the frame may be
/// partial, so `WriteAttempt` fails the whole stream and its sessions reconnect.
async fn send_end(shared: &Arc<Shared>, id: u16) {
    let mut writer = shared.writer.lock().await;
    if !shared.alive.load(Ordering::Acquire) {
        return;
    }
    let mut attempt = WriteAttempt {
        shared: shared.clone(),
        committed: false,
    };
    let frame = [0, 4, (id >> 8) as u8, id as u8, END, 0];
    if writer.stream.write_all(&frame).await.is_ok() && writer.stream.flush().await.is_ok() {
        attempt.committed = true;
        *shared
            .last_activity
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = tokio::time::Instant::now();
    }
}

fn write_packet(
    frame: &mut Vec<u8>,
    session_id: u16,
    target: &Target,
    payload: &[u8],
    first: bool,
    include_addr: bool,
    global_id: Option<[u8; 8]>,
) -> Result<()> {
    ensure!(payload.len() <= MAX_PAYLOAD, "XUDP payload exceeds limit");
    frame.clear();
    let header_reserve = if first || include_addr {
        32 + target.host.len()
    } else {
        8
    };
    frame.reserve(header_reserve + payload.len());
    frame.extend_from_slice(&[0, 0]);
    frame.extend_from_slice(&session_id.to_be_bytes());
    frame.extend_from_slice(&[if first { NEW } else { KEEP }, DATA]);
    if first || include_addr {
        frame.push(UDP);
        vless::encode_address(target, frame)?;
        if first && let Some(global_id) = global_id {
            frame.extend_from_slice(&global_id);
        }
    }
    let size = (frame.len() - 2) as u16;
    frame[..2].copy_from_slice(&size.to_be_bytes());
    frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    frame.extend_from_slice(payload);
    Ok(())
}

#[cfg(test)]
fn packet(
    session_id: u16,
    target: &Target,
    payload: &[u8],
    first: bool,
    global_id: Option<[u8; 8]>,
) -> Result<Vec<u8>> {
    let mut frame = Vec::new();
    write_packet(
        &mut frame, session_id, target, payload, first, true, global_id,
    )?;
    Ok(frame)
}

fn metadata(bytes: &[u8], default: &Target) -> Result<(Target, bool)> {
    ensure!(
        (4..=MAX_METADATA).contains(&bytes.len()),
        "invalid XUDP metadata length"
    );
    let id = u16::from_be_bytes([bytes[0], bytes[1]]);
    let status = bytes[2];
    let flags = bytes[3];
    ensure!(flags & !(DATA | ERROR) == 0, "invalid XUDP options");
    ensure!(flags & ERROR == 0, "XUDP peer rejected session");
    ensure!(
        status == KEEPALIVE || id == SESSION_ID,
        "unexpected XUDP session ID"
    );
    match status {
        END => {
            return Err(
                io::Error::new(io::ErrorKind::ConnectionAborted, "XUDP session ended").into(),
            );
        }
        KEEP | KEEPALIVE => {}
        _ => anyhow::bail!("unexpected XUDP frame status"),
    }
    let target = if bytes.len() == 4 {
        default.clone()
    } else {
        ensure!(status == KEEP && bytes[4] == UDP, "invalid XUDP network");
        let (target, consumed) = vless::decode_address(&bytes[5..])?;
        ensure!(consumed + 5 == bytes.len(), "trailing XUDP metadata");
        target
    };
    ensure!(
        status != KEEPALIVE || flags == 0,
        "XUDP keepalive cannot carry data"
    );
    Ok((target, flags & DATA != 0))
}

#[async_trait]
impl Datagram for Session {
    async fn send(&self, target: &Target, payload: &[u8]) -> Result<()> {
        ensure!(target == &self.target, "XUDP session target changed");
        let mut writer = self.writer.lock().await;
        let w = &mut *writer;
        ensure!(w.usable, "XUDP writer interrupted or closed");
        write_packet(&mut w.buf, SESSION_ID, target, payload, w.first, true, None)?;
        // An interrupted frame cannot be retried on this byte stream. Mark it
        // unusable before the first await, including when the future is dropped.
        w.usable = false;
        w.stream.write_all(&w.buf).await?;
        w.stream.flush().await?;
        w.first = false;
        w.usable = true;
        Ok(())
    }

    async fn recv(&self) -> Result<(Target, Vec<u8>)> {
        let mut reader = self.reader.lock().await;
        ensure!(reader.usable, "XUDP reader interrupted or closed");
        reader.usable = false;
        let mut header = [0u8; MAX_METADATA];
        for _ in 0..256 {
            let length = reader.stream.read_u16().await? as usize;
            ensure!(
                (4..=MAX_METADATA).contains(&length),
                "invalid XUDP metadata length"
            );
            reader.stream.read_exact(&mut header[..length]).await?;
            let (target, data) = metadata(&header[..length], &self.target)?;
            if !data {
                continue;
            }
            let length = reader.stream.read_u16().await? as usize;
            ensure!(length <= MAX_PAYLOAD, "XUDP payload exceeds limit");
            let mut payload = vec![0; length];
            reader.stream.read_exact(&mut payload).await?;
            reader.usable = true;
            return Ok((target, payload));
        }
        anyhow::bail!("too many XUDP control frames without data")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn golden_new_and_keep_packets() {
        let target = Target::new("1.2.3.4", 53).unwrap();
        assert_eq!(
            packet(SESSION_ID, &target, &[0xab, 0xcd], true, None).unwrap(),
            [0, 12, 0, 0, 1, 1, 2, 0, 53, 1, 1, 2, 3, 4, 0, 2, 0xab, 0xcd]
        );
        let next = packet(SESSION_ID, &target, &[], false, None).unwrap();
        assert_eq!(next[4], KEEP);
        assert_eq!(&next[14..], &[0, 0]);
        assert!(packet(SESSION_ID, &target, &vec![0; MAX_PAYLOAD + 1], true, None).is_err());
    }

    #[tokio::test]
    async fn fragmented_response_addresses_keepalives_and_empty_datagrams() {
        let target = Target::new("example.com", 53).unwrap();
        let reply = Target::new("2001:db8::1", 53).unwrap();
        let (local, mut peer) = tokio::io::duplex(1);
        let session = Session::new(Box::new(local), target.clone());
        let mut frame = vec![0, 4, 0, 0, KEEPALIVE, 0];
        let mut response = packet(SESSION_ID, &reply, b"abc", false, None).unwrap();
        frame.append(&mut response);
        frame.extend_from_slice(&[0, 4, 0, 0, KEEP, DATA, 0, 0]);
        let task = tokio::spawn(async move {
            peer.write_all(&frame).await.unwrap();
        });
        assert_eq!(session.recv().await.unwrap(), (reply, b"abc".to_vec()));
        assert_eq!(session.recv().await.unwrap(), (target, vec![]));
        task.await.unwrap();
        assert!(session.recv().await.is_err());
    }

    #[test]
    fn rejects_invalid_headers() {
        let target = Target::new("example.com", 53).unwrap();
        for header in [
            vec![],
            vec![0, 0, KEEP],
            vec![0, 1, KEEP, DATA],
            vec![0, 0, NEW, DATA],
            vec![0, 0, END, 0],
            vec![0, 0, KEEP, ERROR],
            vec![0, 0, KEEP, 4],
            vec![0, 0, KEEP, DATA, 1],
            vec![0, 0, KEEPALIVE, DATA],
        ] {
            assert!(metadata(&header, &target).is_err(), "{header:?}");
        }
    }

    #[tokio::test]
    async fn multiplexer_routes_independent_sessions_and_global_ids() {
        let (local, mut peer) = tokio::io::duplex(64 * 1024);
        let mux = Multiplexer::new(Box::new(local));
        let first_target = Target::new("1.1.1.1", 53).unwrap();
        let second_target = Target::new("example.com", 443).unwrap();
        let first = mux.session(first_target.clone(), Some([11; 8])).unwrap();
        let second = mux.session(second_target.clone(), Some([22; 8])).unwrap();
        let first_reply_target = first_target.clone();
        let second_reply_target = second_target.clone();
        let peer_task = tokio::spawn(async move {
            let mut received = Vec::new();
            for _ in 0..2 {
                let length = peer.read_u16().await.unwrap() as usize;
                let mut metadata = vec![0; length];
                peer.read_exact(&mut metadata).await.unwrap();
                let payload_length = peer.read_u16().await.unwrap() as usize;
                let mut payload = vec![0; payload_length];
                peer.read_exact(&mut payload).await.unwrap();
                assert_eq!(metadata[2], NEW);
                let global_id: [u8; 8] = metadata[metadata.len() - 8..].try_into().unwrap();
                received.push((
                    u16::from_be_bytes([metadata[0], metadata[1]]),
                    global_id,
                    payload,
                ));
            }
            assert_eq!(received[0].1, [11; 8]);
            assert_eq!(received[1].1, [22; 8]);
            peer.write_all(
                &packet(
                    received[1].0,
                    &second_reply_target,
                    b"second-reply",
                    false,
                    None,
                )
                .unwrap(),
            )
            .await
            .unwrap();
            peer.write_all(
                &packet(
                    received[0].0,
                    &first_reply_target,
                    b"first-reply",
                    false,
                    None,
                )
                .unwrap(),
            )
            .await
            .unwrap();
        });
        first.send(&first_target, b"first").await.unwrap();
        second.send(&second_target, b"second").await.unwrap();
        assert_eq!(
            first.recv().await.unwrap(),
            (first_target, b"first-reply".to_vec())
        );
        assert_eq!(
            second.recv().await.unwrap(),
            (second_target, b"second-reply".to_vec())
        );
        peer_task.await.unwrap();
    }

    /// Closing a session behind a busy writer gives up at the deadline
    /// without writing: the stream and the other sessions stay usable.
    #[tokio::test(start_paused = true)]
    async fn close_frames_wait_for_the_writer_without_corrupting_the_stream() {
        let (local, _peer) = tokio::io::duplex(64 * 1024);
        let mux = Multiplexer::new(Box::new(local));
        let target = Target::new("1.1.1.1", 53).unwrap();
        let closing = mux.session(target.clone(), None).unwrap();
        let other = mux.session(target.clone(), None).unwrap();
        let busy = mux.shared.writer.lock().await;
        drop(closing);
        tokio::time::sleep(Duration::from_millis(10)).await;
        assert_eq!(mux.shared.pending_ends.load(Ordering::Acquire), 1);
        tokio::time::sleep(END_DEADLINE).await;
        assert_eq!(mux.shared.pending_ends.load(Ordering::Acquire), 0);
        drop(busy);
        assert!(mux.is_alive());
        other.send(&target, b"still here").await.unwrap();
    }

    /// An END frame cut off mid-write would misalign every later frame: the
    /// whole stream fails and its sessions learn it, so they reconnect.
    #[tokio::test(start_paused = true)]
    async fn a_partly_written_close_frame_fails_the_stream() {
        // Room for four of END's six bytes; the peer never reads.
        let (local, _peer) = tokio::io::duplex(4);
        let mux = Multiplexer::new(Box::new(local));
        let target = Target::new("1.1.1.1", 53).unwrap();
        let closing = mux.session(target.clone(), None).unwrap();
        let other = mux.session(target.clone(), None).unwrap();
        drop(closing);
        tokio::time::sleep(END_DEADLINE + Duration::from_secs(1)).await;
        assert!(!mux.is_alive());
        assert!(other.recv().await.is_err());
        assert!(other.send(&target, b"x").await.is_err());
        assert_eq!(mux.shared.pending_ends.load(Ordering::Acquire), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn closes_behind_a_stalled_writer_stay_bounded() {
        let (local, _peer) = tokio::io::duplex(64 * 1024);
        let mux = Multiplexer::new(Box::new(local));
        let target = Target::new("1.1.1.1", 53).unwrap();
        let busy = mux.shared.writer.lock().await;
        for _ in 0..100 {
            drop(mux.session(target.clone(), None).unwrap());
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
        assert_eq!(
            mux.shared.pending_ends.load(Ordering::Acquire),
            MAX_PENDING_ENDS
        );
        tokio::time::sleep(END_DEADLINE).await;
        assert_eq!(mux.shared.pending_ends.load(Ordering::Acquire), 0);
        drop(busy);
        assert!(mux.is_alive());
    }

    /// Once every session and the multiplexer are gone, a close frame stuck
    /// on a stalled peer no longer holds the stream until its deadline.
    #[tokio::test(start_paused = true)]
    async fn the_last_owner_leaving_releases_the_stream() {
        let (local, _peer) = tokio::io::duplex(4);
        let mux = Multiplexer::new(Box::new(local));
        let target = Target::new("1.1.1.1", 53).unwrap();
        let first = mux.session(target.clone(), None).unwrap();
        let second = mux.session(target, None).unwrap();
        drop(first);
        tokio::time::sleep(Duration::from_millis(10)).await;
        let shared = Arc::downgrade(&mux.shared);
        drop(second);
        drop(mux);
        tokio::time::sleep(Duration::from_millis(10)).await;
        assert!(shared.upgrade().is_none(), "the stream is still held");
    }

    #[tokio::test]
    async fn interrupted_read_cannot_desynchronize_next_packet() {
        let (local, mut peer) = tokio::io::duplex(16);
        let session = Session::new(Box::new(local), Target::new("example.com", 53).unwrap());
        peer.write_all(&[0]).await.unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(10), session.recv())
                .await
                .is_err()
        );
        let error = session.recv().await.unwrap_err();
        assert!(error.to_string().contains("interrupted"));
    }

    #[tokio::test]
    async fn session_send_reuses_write_buffer_across_datagrams() {
        let (local, mut peer) = tokio::io::duplex(64 * 1024);
        let target = Target::new("1.1.1.1", 53).unwrap();
        let session = Session::new(Box::new(local), target.clone());
        let reader = tokio::spawn(async move {
            let mut buf = Vec::new();
            peer.read_to_end(&mut buf).await.unwrap();
            buf
        });

        session.send(&target, &[1u8; 512]).await.unwrap();
        let cap_after_first = session.writer.lock().await.buf.capacity();
        let ptr_after_first = session.writer.lock().await.buf.as_ptr();
        assert!(cap_after_first >= 512);

        session.send(&target, b"small").await.unwrap();
        let writer = session.writer.lock().await;
        assert_eq!(writer.buf.capacity(), cap_after_first);
        assert_eq!(writer.buf.as_ptr(), ptr_after_first);
        drop(writer);
        drop(session);

        let wire = reader.await.unwrap();
        assert!(!wire.is_empty());
    }

    struct CountingStream {
        written: Arc<StdMutex<Vec<u8>>>,
        flushes: Arc<AtomicUsize>,
    }

    impl tokio::io::AsyncRead for CountingStream {
        fn poll_read(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            _buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            std::task::Poll::Pending
        }
    }

    impl tokio::io::AsyncWrite for CountingStream {
        fn poll_write(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<io::Result<usize>> {
            self.written.lock().unwrap().extend_from_slice(buf);
            std::task::Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            self.flushes.fetch_add(1, Ordering::SeqCst);
            std::task::Poll::Ready(Ok(()))
        }

        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn multiplexer_coalesces_flush_when_writes_are_queued() {
        let written = Arc::new(StdMutex::new(Vec::new()));
        let flushes = Arc::new(AtomicUsize::new(0));
        let mux = Multiplexer::new(Box::new(CountingStream {
            written: written.clone(),
            flushes: flushes.clone(),
        }));
        let target = Target::new("1.1.1.1", 53).unwrap();
        let s1 = mux.session(target.clone(), None).unwrap();
        let s2 = mux.session(target.clone(), None).unwrap();
        let s3 = mux.session(target.clone(), None).unwrap();

        let busy = mux.shared.writer.lock().await;
        let t1 = target.clone();
        let t2 = target.clone();
        let t3 = target.clone();
        let h1 = tokio::spawn(async move {
            s1.send(&t1, b"one").await.unwrap();
            s1
        });
        let h2 = tokio::spawn(async move {
            s2.send(&t2, b"two").await.unwrap();
            s2
        });
        let h3 = tokio::spawn(async move {
            s3.send(&t3, b"three").await.unwrap();
            s3
        });
        while mux.shared.pending_writes.load(Ordering::Acquire) < 3 {
            tokio::task::yield_now().await;
        }
        drop(busy);

        let _s1 = h1.await.unwrap();
        let _s2 = h2.await.unwrap();
        let _s3 = h3.await.unwrap();

        assert_eq!(flushes.load(Ordering::SeqCst), 1);
        assert!(!written.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn closing_id_is_not_reused_until_send_end_finishes() {
        let written = Arc::new(StdMutex::new(Vec::new()));
        let flushes = Arc::new(AtomicUsize::new(0));
        let mux = Multiplexer::new(Box::new(CountingStream { written, flushes }));
        let target = Target::new("1.1.1.1", 53).unwrap();
        let s1 = mux.session(target.clone(), None).unwrap();
        assert_eq!(s1.id, 1);

        let busy = mux.shared.writer.lock().await;
        drop(s1);
        // Reset next_id to 1 to simulate u16 wraparound while END for id 1 is still pending.
        mux.shared.next_id.store(1, Ordering::Relaxed);
        let s_next = mux.session(target.clone(), None).unwrap();
        assert_ne!(s_next.id, 1);
        drop(busy);

        while mux.shared.pending_ends.load(Ordering::Acquire) > 0 {
            tokio::task::yield_now().await;
        }
        mux.shared.next_id.store(1, Ordering::Relaxed);
        let s_reused = mux.session(target, None).unwrap();
        assert_eq!(s_reused.id, 1);
    }

    #[tokio::test]
    async fn cancelled_pending_write_flushes_stranded_frames() {
        let written = Arc::new(StdMutex::new(Vec::new()));
        let flushes = Arc::new(AtomicUsize::new(0));
        let mux = Multiplexer::new(Box::new(CountingStream {
            written: written.clone(),
            flushes: flushes.clone(),
        }));
        let target = Target::new("1.1.1.1", 53).unwrap();
        let s1 = mux.session(target.clone(), None).unwrap();
        let s2 = mux.session(target.clone(), None).unwrap();

        let busy = mux.shared.writer.lock().await;
        let t1 = target.clone();
        let h1 = tokio::spawn(async move { s1.send(&t1, b"one").await });
        let h2 = tokio::spawn(async move { s2.send(&target, b"two").await });
        while mux.shared.pending_writes.load(Ordering::Acquire) < 2 {
            tokio::task::yield_now().await;
        }
        // Cancel s2 while s1 is queued; s1 will skip flush seeing pending_writes > 0,
        // and s2's PendingWrite::drop must ensure the stranded frame is flushed.
        drop(busy);
        h2.abort();
        h1.await.unwrap().unwrap();
        let _ = h2.await;
        while mux.shared.needs_flush.load(Ordering::Acquire) {
            tokio::task::yield_now().await;
        }
        assert!(flushes.load(Ordering::SeqCst) >= 1);
        assert!(!written.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn multiplexer_close_aborts_reader_and_fails_active_sessions() {
        let (local, _peer) = tokio::io::duplex(4096);
        let mux = Multiplexer::new(Box::new(local));
        let target = Target::new("1.1.1.1", 53).unwrap();
        let session = mux.session(target.clone(), None).unwrap();
        assert!(mux.is_alive());

        mux.close();
        assert!(!mux.is_alive());
        assert!(mux.session(target.clone(), None).is_err());
        assert!(session.send(&target, b"after-close").await.is_err());
        let err = session.recv().await.unwrap_err();
        assert!(err.to_string().contains("closed"), "{err:#}");
        // Calling close a second time is idempotent.
        mux.close();
    }

    #[tokio::test]
    async fn multiplexer_isolates_option_error_to_rejected_session() {
        let (local, mut peer) = tokio::io::duplex(64 * 1024);
        let mux = Multiplexer::new(Box::new(local));
        let target_a = Target::new("1.1.1.1", 53).unwrap();
        let target_b = Target::new("8.8.8.8", 53).unwrap();
        let target_c = Target::new("9.9.9.9", 53).unwrap();
        let session_a = mux.session(target_a.clone(), None).unwrap();
        let session_b = mux.session(target_b.clone(), None).unwrap();
        let session_c = mux.session(target_c.clone(), None).unwrap();
        let id_a = session_a.id;
        let id_b = session_b.id;
        let id_c = session_c.id;

        let peer_target_b = target_b.clone();
        let peer_task = tokio::spawn(async move {
            // Drain initial NEW frames from A, B, and C.
            for _ in 0..3 {
                let meta_len = peer.read_u16().await.unwrap() as usize;
                let mut meta = vec![0u8; meta_len];
                peer.read_exact(&mut meta).await.unwrap();
                let payload_len = peer.read_u16().await.unwrap() as usize;
                let mut payload = vec![0u8; payload_len];
                peer.read_exact(&mut payload).await.unwrap();
            }
            // Reject session A with END | ERROR (0x02).
            let end_err = [0, 4, (id_a >> 8) as u8, id_a as u8, END, ERROR];
            peer.write_all(&end_err).await.unwrap();
            // Reject session C with KEEP | DATA | ERROR (carries payload to consume).
            let keep_err = [
                0,
                4,
                (id_c >> 8) as u8,
                id_c as u8,
                KEEP,
                DATA | ERROR,
                0,
                3,
                b'e',
                b'r',
                b'r',
            ];
            peer.write_all(&keep_err).await.unwrap();
            // Deliver a normal reply to session B.
            peer.write_all(&packet(id_b, &peer_target_b, b"b-reply-1", false, None).unwrap())
                .await
                .unwrap();
            // Receive a follow-up packet from session B and reply again.
            let meta_len = peer.read_u16().await.unwrap() as usize;
            let mut meta = vec![0u8; meta_len];
            peer.read_exact(&mut meta).await.unwrap();
            assert_eq!(u16::from_be_bytes([meta[0], meta[1]]), id_b);
            let payload_len = peer.read_u16().await.unwrap() as usize;
            let mut payload = vec![0u8; payload_len];
            peer.read_exact(&mut payload).await.unwrap();
            assert_eq!(payload, b"b-second");
            peer.write_all(&packet(id_b, &peer_target_b, b"b-reply-2", false, None).unwrap())
                .await
                .unwrap();
        });

        session_a.send(&target_a, b"a-first").await.unwrap();
        session_b.send(&target_b, b"b-first").await.unwrap();
        session_c.send(&target_c, b"c-first").await.unwrap();

        let err_a = session_a.recv().await.unwrap_err();
        assert!(err_a.to_string().contains("rejected"), "{err_a:#}");
        assert!(session_a.send(&target_a, b"a-after-error").await.is_err());

        let err_c = session_c.recv().await.unwrap_err();
        assert!(err_c.to_string().contains("rejected"), "{err_c:#}");
        assert!(session_c.send(&target_c, b"c-after-error").await.is_err());

        assert!(mux.is_alive(), "multiplexer must remain alive");
        assert_eq!(
            session_b.recv().await.unwrap(),
            (target_b.clone(), b"b-reply-1".to_vec())
        );
        session_b.send(&target_b, b"b-second").await.unwrap();
        assert_eq!(
            session_b.recv().await.unwrap(),
            (target_b.clone(), b"b-reply-2".to_vec())
        );
        peer_task.await.unwrap();
    }

    #[tokio::test]
    async fn next_id_starts_at_one_and_skips_zero_on_wraparound() {
        let (local, _peer) = tokio::io::duplex(4096);
        let mux = Multiplexer::new(Box::new(local));
        let target = Target::new("1.1.1.1", 53).unwrap();

        let first = mux.session(target.clone(), None).unwrap();
        assert_eq!(first.id, 1);
        drop(first);
        while mux.shared.pending_ends.load(Ordering::Acquire) > 0 {
            tokio::task::yield_now().await;
        }

        mux.shared.next_id.store(u16::MAX, Ordering::Relaxed);
        let max_s = mux.session(target.clone(), None).unwrap();
        assert_eq!(max_s.id, u16::MAX);
        // Next allocation wraps past 0 directly to 1 (never allocating 0).
        let wrapped = mux.session(target, None).unwrap();
        assert_eq!(wrapped.id, 1);
        assert_ne!(wrapped.id, 0);
    }

    #[tokio::test]
    async fn mux_session_uses_compact_keep_and_supports_dynamic_target_updates() {
        let (local, mut peer) = tokio::io::duplex(64 * 1024);
        let mux = Multiplexer::new(Box::new(local));
        let target_a = Target::new("1.1.1.1", 53).unwrap();
        let target_b = Target::new("8.8.8.8", 5353).unwrap();
        let session = mux.session(target_a.clone(), Some([0x77; 8])).unwrap();
        assert_eq!(session.id, 1);

        let expected_a = target_a.clone();
        let expected_b = target_b.clone();
        let peer_task = tokio::spawn(async move {
            // Frame 1: NEW with address + global_id.
            let len1 = peer.read_u16().await.unwrap() as usize;
            let mut m1 = vec![0u8; len1];
            peer.read_exact(&mut m1).await.unwrap();
            let plen1 = peer.read_u16().await.unwrap() as usize;
            let mut p1 = vec![0u8; plen1];
            peer.read_exact(&mut p1).await.unwrap();
            assert_eq!(u16::from_be_bytes([m1[0], m1[1]]), 1);
            assert_eq!(m1[2], NEW);
            assert_eq!(m1[3], DATA);
            assert_eq!(m1[4], UDP);
            let (addr1, consumed1) = vless::decode_address(&m1[5..]).unwrap();
            assert_eq!(addr1, expected_a);
            assert_eq!(&m1[5 + consumed1..], &[0x77; 8]);
            assert_eq!(p1, b"pkt-1");

            // Frame 2: same target -> compact 4-byte KEEP (no network/address).
            let len2 = peer.read_u16().await.unwrap() as usize;
            assert_eq!(len2, 4, "unchanged KEEP must omit address (4B metadata)");
            let mut m2 = vec![0u8; len2];
            peer.read_exact(&mut m2).await.unwrap();
            let plen2 = peer.read_u16().await.unwrap() as usize;
            let mut p2 = vec![0u8; plen2];
            peer.read_exact(&mut p2).await.unwrap();
            let parsed2 = multiplexed_metadata(&m2).unwrap();
            assert_eq!(parsed2.id, 1);
            assert_eq!(parsed2.status, KEEP);
            assert!(parsed2.data);
            assert!(parsed2.target.is_none());
            assert_eq!(p2, b"pkt-2");

            // Frame 3: switched target -> KEEP carrying [UDP + new address].
            let len3 = peer.read_u16().await.unwrap() as usize;
            assert!(len3 > 4, "changed target KEEP must encode new destination");
            let mut m3 = vec![0u8; len3];
            peer.read_exact(&mut m3).await.unwrap();
            let plen3 = peer.read_u16().await.unwrap() as usize;
            let mut p3 = vec![0u8; plen3];
            peer.read_exact(&mut p3).await.unwrap();
            let parsed3 = multiplexed_metadata(&m3).unwrap();
            assert_eq!(parsed3.id, 1);
            assert_eq!(parsed3.status, KEEP);
            assert!(parsed3.data);
            assert_eq!(parsed3.target, Some(expected_b));
            assert_eq!(p3, b"pkt-3");

            // Frame 4: same new target again -> compact 4-byte KEEP!
            let len4 = peer.read_u16().await.unwrap() as usize;
            assert_eq!(
                len4, 4,
                "subsequent packet to new target must be compact 4B KEEP"
            );
            let mut m4 = vec![0u8; len4];
            peer.read_exact(&mut m4).await.unwrap();
            let plen4 = peer.read_u16().await.unwrap() as usize;
            let mut p4 = vec![0u8; plen4];
            peer.read_exact(&mut p4).await.unwrap();
            let parsed4 = multiplexed_metadata(&m4).unwrap();
            assert_eq!(parsed4.id, 1);
            assert_eq!(parsed4.status, KEEP);
            assert!(parsed4.target.is_none());
            assert_eq!(p4, b"pkt-4");
        });

        session.send(&target_a, b"pkt-1").await.unwrap();
        session.send(&target_a, b"pkt-2").await.unwrap();
        session.send(&target_b, b"pkt-3").await.unwrap();
        session.send(&target_b, b"pkt-4").await.unwrap();
        peer_task.await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn multiplexer_sends_periodic_keepalive_when_idle() {
        let (local, mut peer) = tokio::io::duplex(4096);
        let _mux = Multiplexer::new(Box::new(local));

        tokio::time::advance(KEEPALIVE_INTERVAL + Duration::from_secs(1)).await;
        let mut frame = [0u8; 6];
        peer.read_exact(&mut frame).await.unwrap();
        assert_eq!(frame, [0, 4, 0, 0, KEEPALIVE, 0]);
        let parsed = multiplexed_metadata(&frame[2..]).unwrap();
        assert_eq!(parsed.status, KEEPALIVE);
        assert!(!parsed.data);
        assert!(!parsed.error);
        assert!(parsed.target.is_none());
    }

    #[tokio::test]
    async fn multiplexer_enforces_session_capacity_and_pool_opens_second_stream() {
        let (local1, _peer1) = tokio::io::duplex(4096);
        let mux1 = Multiplexer::with_max_sessions(Box::new(local1), 2);
        let mut pool = MuxPool::new();
        pool.insert(&mux1);

        let target = Target::new("1.1.1.1", 53).unwrap();
        let _s1 = mux1.session(target.clone(), None).unwrap();
        assert!(!mux1.is_at_capacity());
        assert!(pool.get_available().is_some());

        let _s2 = mux1.session(target.clone(), None).unwrap();
        assert_eq!(mux1.active_sessions(), 2);
        assert!(mux1.is_at_capacity());
        assert!(mux1.session(target.clone(), None).is_err());
        assert!(
            pool.get_available().is_none(),
            "pool should require opening a second mux stream when full"
        );

        let (local2, _peer2) = tokio::io::duplex(4096);
        let mux2 = Multiplexer::with_max_sessions(Box::new(local2), 2);
        pool.insert(&mux2);
        let avail = pool.get_available().expect("second mux stream available");
        let _s3 = avail.session(target, None).unwrap();
        assert_eq!(mux2.active_sessions(), 1);
    }

    #[tokio::test]
    async fn multiplexer_rotates_after_max_reuse_times_while_keeping_existing_sessions_alive() {
        let (local1, _peer1) = tokio::io::duplex(4096);
        let mux1 = Multiplexer::with_limits(Box::new(local1), 16, 2);
        let mut pool = MuxPool::new();
        pool.insert(&mux1);

        let target = Target::new("1.1.1.1", 53).unwrap();
        let s1 = mux1.session(target.clone(), None).unwrap();
        let s2 = mux1.session(target.clone(), None).unwrap();
        // Close s1 so active_sessions drops to 1 (< max_sessions 16), while total_sessions is 2.
        drop(s1);
        assert_eq!(mux1.total_sessions(), 2);
        assert!(
            mux1.is_at_capacity(),
            "max_reuse_times=2 must mark mux full"
        );
        assert!(pool.get_available().is_none());
        assert!(mux1.session(target.clone(), None).is_err());
        assert!(mux1.is_alive(), "existing s2 must stay alive");
        drop(s2);

        let (local2, _peer2) = tokio::io::duplex(4096);
        let mux2 = Multiplexer::with_limits(Box::new(local2), 16, 2);
        pool.insert(&mux2);
        assert!(pool.get_available().is_some());
    }
}
