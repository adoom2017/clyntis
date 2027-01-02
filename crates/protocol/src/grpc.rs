//! Mihomo gRPC Gun transport over HTTP/2.
use crate::BoxStream;
use anyhow::Result;
use bytes::Bytes;
use std::{
    collections::HashMap,
    future::Future,
    hash::{Hash, Hasher},
    io,
    pin::Pin,
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    task::{Context, Poll, ready},
    time::Duration,
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

const MAX_FRAME: usize = 4 * 1024 * 1024;
const WRITE_CHUNK: usize = 16 * 1024;
const KEEP_CAPACITY: usize = 16 * 1024;
const COMPACT_STREAM_WINDOW_SIZE: u32 = 1024 * 1024;
const COMPACT_CONNECTION_WINDOW_SIZE: u32 = 2 * 1024 * 1024;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(20);
const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

fn grpc_h2_profile(
    fingerprint: Option<crate::tls::TlsFingerprint>,
    compact: bool,
) -> crate::tls::H2BrowserProfile {
    let profile = crate::tls::H2BrowserProfile::for_fingerprint(
        fingerprint.unwrap_or(crate::tls::TlsFingerprint::Chrome),
    );
    if compact {
        profile.with_window_caps(COMPACT_STREAM_WINDOW_SIZE, COMPACT_CONNECTION_WINDOW_SIZE)
    } else {
        profile
    }
}

fn default_user_agent<'a>(
    options: &'a clyntis_config::GrpcOptions,
    fingerprint: Option<crate::tls::TlsFingerprint>,
    now_unix_secs: Option<i64>,
) -> std::borrow::Cow<'a, str> {
    if !options.grpc_user_agent.is_empty() {
        return std::borrow::Cow::Borrowed(&options.grpc_user_agent);
    }
    match fingerprint {
        Some(fp) if fp != crate::tls::TlsFingerprint::Native => {
            let ua = match now_unix_secs {
                Some(now) => crate::tls::browser_user_agent_at(fp, now),
                None => crate::tls::browser_user_agent(fp),
            };
            std::borrow::Cow::Owned(ua)
        }
        _ => std::borrow::Cow::Borrowed("grpc-go/1.36.0"),
    }
}

fn effective_idle_timeout(options: &clyntis_config::GrpcOptions) -> Option<Duration> {
    match options.idle_timeout {
        None => Some(DEFAULT_IDLE_TIMEOUT),
        Some(0) => None,
        Some(secs) => Some(Duration::from_secs(secs)),
    }
}

fn release_if_large(buffer: &mut Vec<u8>) {
    if buffer.is_empty() && buffer.capacity() > KEEP_CAPACITY {
        *buffer = Vec::new();
    }
}

fn varint_len(mut value: usize) -> usize {
    let mut len = 1;
    while value >= 0x80 {
        value >>= 7;
        len += 1;
    }
    len
}

fn varint(mut value: usize, out: &mut Vec<u8>) {
    loop {
        let mut byte = (value & 0x7f) as u8;
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if value == 0 {
            break;
        }
    }
}

fn decode_varint(bytes: &[u8]) -> Option<(usize, usize)> {
    let mut value = 0usize;
    for (i, byte) in bytes.iter().copied().take(10).enumerate() {
        let shifted = usize::from(byte & 0x7f).checked_shl((i * 7) as u32)?;
        value |= shifted;
        if byte & 0x80 == 0 {
            return Some((value, i + 1));
        }
    }
    None
}

fn gun_frame_len(payload_len: usize) -> usize {
    5 + 1 + varint_len(payload_len) + payload_len
}

fn gun_frame(payload: &[u8]) -> Bytes {
    let proto_len = 1 + varint_len(payload.len()) + payload.len();
    let mut frame = Vec::with_capacity(5 + proto_len);
    frame.push(0);
    frame.extend_from_slice(&(proto_len as u32).to_be_bytes());
    frame.push(0x0a);
    varint(payload.len(), &mut frame);
    frame.extend_from_slice(payload);
    Bytes::from(frame)
}

#[derive(Clone)]
struct Physical {
    id: u64,
    sender: h2::client::SendRequest<Bytes>,
    active: Arc<AtomicUsize>,
    last_used: Arc<Mutex<tokio::time::Instant>>,
}
static POOL: OnceLock<Mutex<HashMap<String, Vec<Physical>>>> = OnceLock::new();
static NEXT_PHYSICAL_ID: AtomicU64 = AtomicU64::new(1);
static CONNECT_LOCKS: OnceLock<Vec<tokio::sync::Mutex<()>>> = OnceLock::new();

fn touch_last_used(last_used: &Mutex<tokio::time::Instant>) {
    *last_used.lock().unwrap_or_else(|e| e.into_inner()) = tokio::time::Instant::now();
}

async fn connect_lock(key: &str) -> tokio::sync::MutexGuard<'static, ()> {
    let locks =
        CONNECT_LOCKS.get_or_init(|| (0..64).map(|_| tokio::sync::Mutex::new(())).collect());
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    key.hash(&mut hasher);
    locks[hasher.finish() as usize % locks.len()].lock().await
}

fn effective_authority<'a>(
    authority: &'a str,
    options: &'a clyntis_config::GrpcOptions,
) -> &'a str {
    options
        .authority
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(authority)
}

fn key(
    transport_identity: &str,
    endpoint: &str,
    authority: &str,
    options: &clyntis_config::GrpcOptions,
    secure: bool,
) -> String {
    let auth = effective_authority(authority, options);
    format!(
        "{transport_identity}|{secure}|{endpoint}|{auth}|{}|{}|{}|{}|{:?}|{}",
        options.grpc_service_name,
        options.grpc_user_agent,
        options.ping_interval,
        options.multi_mode,
        options.idle_timeout,
        options.permit_without_stream
    )
}

fn reuse_least_loaded(
    load: usize,
    connections: usize,
    options: &clyntis_config::GrpcOptions,
) -> bool {
    if load == 0 {
        return true;
    }
    if options.max_connections > 0 {
        connections >= options.max_connections || load < options.min_streams
    } else {
        options.max_streams == 0 || load < options.max_streams
    }
}

fn evict_stale_in_list(
    list: &mut Vec<Physical>,
    now: tokio::time::Instant,
    idle_limit: Option<Duration>,
    expired: &mut Vec<Physical>,
) {
    let Some(limit) = idle_limit else {
        return;
    };
    list.retain(|entry| {
        if entry.active.load(Ordering::Acquire) == 0 {
            let last = *entry.last_used.lock().unwrap_or_else(|e| e.into_inner());
            if now.saturating_duration_since(last) >= limit {
                expired.push(entry.clone());
                return false;
            }
        }
        true
    });
}

#[cfg(test)]
fn pooled(key: &str, options: &clyntis_config::GrpcOptions) -> Option<Physical> {
    let pool = POOL.get_or_init(Default::default);
    let now = tokio::time::Instant::now();
    let idle_limit = effective_idle_timeout(options);
    let mut expired = Vec::new();
    let selected = {
        let mut map = pool.lock().unwrap_or_else(|e| e.into_inner());
        let selected = map.get_mut(key).and_then(|list| {
            evict_stale_in_list(list, now, idle_limit, &mut expired);
            let least = list
                .iter()
                .min_by_key(|entry| entry.active.load(Ordering::Acquire))?;
            let load = least.active.load(Ordering::Acquire);
            reuse_least_loaded(load, list.len(), options).then(|| least.clone())
        });
        if map.get(key).is_some_and(Vec::is_empty) {
            map.remove(key);
        }
        selected
    };
    drop(expired);
    selected
}

fn acquire_pooled(
    key: &str,
    options: &clyntis_config::GrpcOptions,
) -> Option<(Physical, ActiveLease)> {
    let pool = POOL.get_or_init(Default::default);
    let now = tokio::time::Instant::now();
    let idle_limit = effective_idle_timeout(options);
    let mut expired = Vec::new();
    let acquired = {
        let mut map = pool.lock().unwrap_or_else(|e| e.into_inner());
        let acquired = map.get_mut(key).and_then(|list| {
            evict_stale_in_list(list, now, idle_limit, &mut expired);
            let least = list
                .iter()
                .min_by_key(|entry| entry.active.load(Ordering::Acquire))?;
            let load = least.active.load(Ordering::Acquire);
            if !reuse_least_loaded(load, list.len(), options) {
                return None;
            }
            let lease = ActiveLease::new(least.active.clone(), least.last_used.clone());
            Some((least.clone(), lease))
        });
        if map.get(key).is_some_and(Vec::is_empty) {
            map.remove(key);
        }
        acquired
    };
    drop(expired);
    acquired
}

fn evict_if_idle(key: &str, id: u64, now: tokio::time::Instant, limit: Duration) -> bool {
    let mut expired = Vec::new();
    let evicted = {
        let mut map = POOL
            .get_or_init(Default::default)
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let mut evicted = false;
        let remove_key = if let Some(list) = map.get_mut(key) {
            list.retain(|entry| {
                if entry.id == id && entry.active.load(Ordering::Acquire) == 0 {
                    let last = *entry.last_used.lock().unwrap_or_else(|e| e.into_inner());
                    if now.saturating_duration_since(last) >= limit {
                        evicted = true;
                        expired.push(entry.clone());
                        return false;
                    }
                }
                true
            });
            list.is_empty()
        } else {
            false
        };
        if remove_key {
            map.remove(key);
        }
        evicted
    };
    drop(expired);
    evicted
}

/// How long a PING may go unanswered: the interval, within 5–20 s.
fn ping_timeout(interval: Duration) -> Duration {
    interval.clamp(Duration::from_secs(5), Duration::from_secs(20))
}

/// Forgets every pooled HTTP/2 connection so new streams dial afresh: after
/// a network change the pooled ones may be bound to a gone interface, and
/// HTTP/2 still reports them ready. A forgotten connection closes once its
/// last stream ends.
pub fn reset_pool() {
    if let Some(pool) = POOL.get() {
        pool.lock().unwrap_or_else(|e| e.into_inner()).clear();
    }
}

fn remove_physical(key: &str, id: u64) {
    let mut map = POOL
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let remove_key = if let Some(list) = map.get_mut(key) {
        list.retain(|physical| physical.id != id);
        list.is_empty()
    } else {
        false
    };
    if remove_key {
        map.remove(key);
    }
}

struct ActiveLease {
    active: Arc<AtomicUsize>,
    last_used: Arc<Mutex<tokio::time::Instant>>,
    transferred: bool,
}
impl ActiveLease {
    fn new(active: Arc<AtomicUsize>, last_used: Arc<Mutex<tokio::time::Instant>>) -> Self {
        touch_last_used(&last_used);
        active.fetch_add(1, Ordering::AcqRel);
        Self {
            active,
            last_used,
            transferred: false,
        }
    }
    fn transfer(mut self) -> (Arc<AtomicUsize>, Arc<Mutex<tokio::time::Instant>>) {
        self.transferred = true;
        (self.active.clone(), self.last_used.clone())
    }
}
impl Drop for ActiveLease {
    fn drop(&mut self) {
        if !self.transferred {
            touch_last_used(&self.last_used);
            self.active.fetch_sub(1, Ordering::Release);
        }
    }
}

/// Acquires a pooled HTTP/2 connection before invoking `dial()`, avoiding a
/// wasted TCP handshake on pool hits.
pub async fn connect_lazy<F, Fut>(
    endpoint: &str,
    authority: &str,
    options: &clyntis_config::GrpcOptions,
    tls: Option<(crate::tls::TlsConnectConfig, Arc<crate::tls::Clock>)>,
    transport_identity: &str,
    dial: F,
) -> Result<GrpcStream>
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = Result<BoxStream>>,
{
    let tls = tls.map(|(config, clock)| (config, crate::tls::TlsExtras::default(), clock));
    connect_lazy_with_extras(endpoint, authority, options, tls, transport_identity, dial).await
}

/// Acquires a pooled HTTP/2 connection before invoking `dial()`, applying
/// `TlsExtras` (pinning, custom CA, ECH) inside the handshake timeout while
/// preserving `:scheme: https` on TLS/REALITY connections.
pub async fn connect_lazy_with_extras<F, Fut>(
    endpoint: &str,
    authority: &str,
    options: &clyntis_config::GrpcOptions,
    tls: Option<(
        crate::tls::TlsConnectConfig,
        crate::tls::TlsExtras,
        Arc<crate::tls::Clock>,
    )>,
    transport_identity: &str,
    dial: F,
) -> Result<GrpcStream>
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = Result<BoxStream>>,
{
    let secure = tls.is_some();
    let fingerprint = tls.as_ref().map(|(config, _, _)| config.fingerprint);
    let clock_unix_secs = tls.as_ref().and_then(|(_, _, clock)| clock.unix_seconds());
    let effective_auth = effective_authority(authority, options);
    let pool_key = key(
        transport_identity,
        endpoint,
        effective_auth,
        options,
        secure,
    );
    let creation_guard = connect_lock(&pool_key).await;
    let mut dial = Some(dial);
    let (mut sender, lease) = loop {
        if let Some((physical, lease)) = acquire_pooled(&pool_key, options) {
            match physical.sender.ready().await {
                Ok(sender) => {
                    drop(dial.take());
                    break (sender, lease);
                }
                Err(_) => {
                    remove_physical(&pool_key, physical.id);
                    drop(lease);
                    continue;
                }
            }
        }
        let dial_fn = dial.take().expect("gRPC transport dialer invoked once");
        let mut stream = dial_fn().await?;
        let (sender, mut connection) = tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
            if let Some((config, extras, clock)) = tls.as_ref() {
                stream = crate::tls::SecureConnector::new(clock.clone())
                    .connect_with_extras(stream, config, extras)
                    .await?;
            }
            let mut builder = h2::client::Builder::new();
            let h2_profile = grpc_h2_profile(
                fingerprint,
                cfg!(any(target_os = "ios", target_os = "android")),
            );
            h2_profile.apply(&mut builder);
            Ok::<_, anyhow::Error>(builder.handshake(stream).await?)
        })
        .await
        .map_err(|_| anyhow::anyhow!("gRPC handshake timed out"))??;
        let active = Arc::new(AtomicUsize::new(0));
        let last_used = Arc::new(Mutex::new(tokio::time::Instant::now()));
        let lease = ActiveLease::new(active.clone(), last_used.clone());
        let id = NEXT_PHYSICAL_ID.fetch_add(1, Ordering::Relaxed);
        POOL.get_or_init(Default::default)
            .lock()
            .unwrap()
            .entry(pool_key.clone())
            .or_default()
            .push(Physical {
                id,
                sender: sender.clone(),
                active: active.clone(),
                last_used: last_used.clone(),
            });
        let ping_interval =
            (options.ping_interval > 0).then(|| Duration::from_secs(options.ping_interval));
        let ping = ping_interval.and_then(|_| connection.ping_pong());
        let idle_limit = effective_idle_timeout(options);
        let permit_without_stream = options.permit_without_stream;
        let cleanup_key = pool_key.clone();
        let driver = tokio::spawn(async move {
            if let Err(error) = connection.await {
                tracing::debug!(%error, "gRPC HTTP/2 connection closed");
            }
            remove_physical(&cleanup_key, id);
        });
        if ping.is_some() || idle_limit.is_some() {
            let monitor_key = pool_key.clone();
            let driver = driver.abort_handle();
            let monitor_active = active.clone();
            let monitor_last_used = last_used.clone();
            tokio::spawn(async move {
                let mut ping = ping;
                let mut next_ping = ping_interval.map(|iv| tokio::time::Instant::now() + iv);
                loop {
                    if driver.is_finished() {
                        break;
                    }
                    let now = tokio::time::Instant::now();
                    let idle_deadline = if let Some(limit) = idle_limit {
                        if monitor_active.load(Ordering::Acquire) == 0 {
                            let last = *monitor_last_used.lock().unwrap_or_else(|e| e.into_inner());
                            let expire_at = last + limit;
                            if now >= expire_at {
                                if evict_if_idle(&monitor_key, id, now, limit) {
                                    tracing::debug!("gRPC HTTP/2 idle connection evicted");
                                    driver.abort();
                                    break;
                                }
                                Some(now + limit)
                            } else {
                                Some(expire_at)
                            }
                        } else {
                            Some(now + limit)
                        }
                    } else {
                        None
                    };
                    if let (Some(iv), Some(due)) = (ping_interval, next_ping)
                        && now >= due
                    {
                        next_ping = Some(now + iv);
                        let should_ping =
                            permit_without_stream || monitor_active.load(Ordering::Acquire) > 0;
                        if should_ping && let Some(pinger) = ping.as_mut() {
                            // A dead link never answers: without a deadline the
                            // pinger waited forever and new streams kept joining it.
                            match tokio::time::timeout(
                                ping_timeout(iv),
                                pinger.ping(h2::Ping::opaque()),
                            )
                            .await
                            {
                                Ok(Ok(_)) => {}
                                Ok(Err(_)) => break,
                                Err(_) => {
                                    tracing::debug!(
                                        "gRPC HTTP/2 ping unanswered; closing the connection"
                                    );
                                    remove_physical(&monitor_key, id);
                                    // Dropping the connection fails its streams now
                                    // instead of when TCP gives up.
                                    driver.abort();
                                    break;
                                }
                            }
                        }
                        continue;
                    }
                    let wake = match (idle_deadline, next_ping) {
                        (Some(a), Some(b)) => a.min(b),
                        (Some(a), None) => a,
                        (None, Some(b)) => b,
                        (None, None) => break,
                    };
                    tokio::time::sleep_until(wake).await;
                }
            });
        }
        break (sender.ready().await?, lease);
    };
    drop(creation_guard);
    let path = if options.grpc_service_name.starts_with('/') {
        options.grpc_service_name.clone()
    } else {
        let service = if options.grpc_service_name.is_empty() {
            "GunService"
        } else {
            &options.grpc_service_name
        };
        let method = if options.multi_mode {
            "TunMulti"
        } else {
            "Tun"
        };
        format!("/{service}/{method}")
    };
    let scheme = if secure { "https" } else { "http" };
    let user_agent = default_user_agent(options, fingerprint, clock_unix_secs);
    let request = http::Request::post(format!("{scheme}://{effective_auth}{path}"))
        .header(http::header::CONTENT_TYPE, "application/grpc")
        .header(http::header::USER_AGENT, user_agent.as_ref())
        .header("te", "trailers")
        .body(())?;
    let (response, send) = sender.send_request(request, false)?;
    let (active, last_used) = lease.transfer();
    Ok(GrpcStream {
        send,
        response: Some(response),
        recv: None,
        incoming: vec![],
        payload: vec![],
        payload_at: 0,
        unreleased_incoming: 0,
        unreleased_payload: 0,
        multi_mode: options.multi_mode,
        data_ended: false,
        closed: false,
        write_shutdown: false,
        active,
        last_used,
    })
}

pub async fn connect(
    stream: BoxStream,
    endpoint: &str,
    authority: &str,
    options: &clyntis_config::GrpcOptions,
    tls: Option<(crate::tls::TlsConnectConfig, Arc<crate::tls::Clock>)>,
    transport_identity: &str,
) -> Result<BoxStream> {
    let grpc = connect_lazy(
        endpoint,
        authority,
        options,
        tls,
        transport_identity,
        move || async move { Ok(stream) },
    )
    .await?;
    Ok(Box::new(grpc))
}

pub struct GrpcStream {
    send: h2::SendStream<Bytes>,
    response: Option<h2::client::ResponseFuture>,
    recv: Option<h2::RecvStream>,
    incoming: Vec<u8>,
    payload: Vec<u8>,
    payload_at: usize,
    unreleased_incoming: usize,
    unreleased_payload: usize,
    multi_mode: bool,
    data_ended: bool,
    closed: bool,
    write_shutdown: bool,
    active: Arc<AtomicUsize>,
    last_used: Arc<Mutex<tokio::time::Instant>>,
}

impl Drop for GrpcStream {
    fn drop(&mut self) {
        touch_last_used(&self.last_used);
        self.active.fetch_sub(1, Ordering::Release);
    }
}

impl GrpcStream {
    fn release_capacity(&mut self, bytes: usize) {
        if bytes > 0
            && let Some(recv) = self.recv.as_mut()
        {
            let _ = recv.flow_control().release_capacity(bytes);
        }
    }

    fn parse(&mut self) -> io::Result<bool> {
        if self.incoming.len() < 5 {
            return Ok(false);
        }
        if self.incoming[0] != 0 {
            return Err(io::Error::other("compressed gRPC messages are unsupported"));
        }
        let length = u32::from_be_bytes(self.incoming[1..5].try_into().unwrap()) as usize;
        if length > MAX_FRAME {
            return Err(io::Error::other("oversized gRPC message"));
        }
        let total = 5 + length;
        if self.incoming.len() < total {
            return Ok(false);
        }
        // Valid 0-byte proto3 Hunk{} / MultiHunk{}: [0, 0, 0, 0, 0].
        if length == 0 {
            let remaining = self.incoming.len() - total;
            let drained_unreleased = self.unreleased_incoming.saturating_sub(remaining);
            self.unreleased_incoming = self.unreleased_incoming.min(remaining);
            self.release_capacity(drained_unreleased);
            self.incoming.drain(..total);
            release_if_large(&mut self.incoming);
            return Ok(true);
        }
        let proto = &self.incoming[5..total];
        if proto.first() != Some(&0x0a) {
            return Err(io::Error::other("invalid Gun protobuf message"));
        }
        let (payload_len, prefix) = decode_varint(&proto[1..])
            .ok_or_else(|| io::Error::other("invalid Gun protobuf length"))?;
        let start = 1 + prefix;
        let single_end = start.checked_add(payload_len);
        if single_end == Some(proto.len()) {
            let payload_start = 5 + start;
            let remaining = self.incoming.len() - total;
            let drained_unreleased = self.unreleased_incoming.saturating_sub(remaining);
            self.unreleased_incoming = self.unreleased_incoming.min(remaining);
            let release_now = drained_unreleased.saturating_sub(payload_len);
            self.unreleased_payload += drained_unreleased - release_now;
            self.release_capacity(release_now);

            if payload_len == 0 {
                self.incoming.drain(..total);
                release_if_large(&mut self.incoming);
            } else if total == self.incoming.len() {
                self.payload.clear();
                std::mem::swap(&mut self.payload, &mut self.incoming);
                self.payload_at = payload_start;
                release_if_large(&mut self.incoming);
            } else if remaining < payload_len {
                self.payload.clear();
                self.payload.extend_from_slice(&self.incoming[total..]);
                self.incoming.truncate(total);
                std::mem::swap(&mut self.payload, &mut self.incoming);
                self.payload_at = payload_start;
                release_if_large(&mut self.incoming);
            } else {
                self.payload.clear();
                self.payload
                    .extend_from_slice(&self.incoming[payload_start..total]);
                self.payload_at = 0;
                self.incoming.drain(..total);
                release_if_large(&mut self.incoming);
            }
            return Ok(true);
        }
        if !self.multi_mode {
            return Err(io::Error::other("invalid Gun protobuf payload"));
        }
        // MultiHunk: repeated `bytes data = 1` (0x0a <varint> <bytes>) fields.
        let mut cursor = 0usize;
        let mut ranges = Vec::new();
        let mut total_payload = 0usize;
        while cursor < proto.len() {
            if proto[cursor] != 0x0a {
                return Err(io::Error::other("invalid Gun MultiHunk protobuf message"));
            }
            let (chunk_len, vlen) = decode_varint(&proto[cursor + 1..])
                .ok_or_else(|| io::Error::other("invalid Gun MultiHunk protobuf length"))?;
            let data_start = cursor + 1 + vlen;
            let data_end = data_start
                .checked_add(chunk_len)
                .filter(|&end| end <= proto.len())
                .ok_or_else(|| io::Error::other("invalid Gun MultiHunk protobuf payload"))?;
            if chunk_len > 0 {
                ranges.push((5 + data_start, 5 + data_end));
                total_payload += chunk_len;
            }
            cursor = data_end;
        }
        let remaining = self.incoming.len() - total;
        let drained_unreleased = self.unreleased_incoming.saturating_sub(remaining);
        self.unreleased_incoming = self.unreleased_incoming.min(remaining);
        let release_now = drained_unreleased.saturating_sub(total_payload);
        self.unreleased_payload += drained_unreleased - release_now;
        self.release_capacity(release_now);

        self.payload.clear();
        self.payload_at = 0;
        if total_payload > 0 {
            self.payload.reserve(total_payload);
            for (s, e) in ranges {
                self.payload.extend_from_slice(&self.incoming[s..e]);
            }
        }
        self.incoming.drain(..total);
        release_if_large(&mut self.incoming);
        Ok(true)
    }
}

impl AsyncRead for GrpcStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if out.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let mut frames = 0;
        loop {
            if self.payload_at < self.payload.len() {
                let n = out.remaining().min(self.payload.len() - self.payload_at);
                out.put_slice(&self.payload[self.payload_at..self.payload_at + n]);
                self.payload_at += n;
                let release = self.unreleased_payload.min(n);
                self.unreleased_payload -= release;
                self.release_capacity(release);
                if self.payload_at == self.payload.len() {
                    self.payload.clear();
                    self.payload_at = 0;
                    release_if_large(&mut self.payload);
                }
                return Poll::Ready(Ok(()));
            }
            if self.parse()? {
                frames += 1;
                if frames >= 64 {
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                }
                continue;
            }
            if self.closed {
                return Poll::Ready(Ok(()));
            }
            if self.recv.is_none() {
                let response = ready!(
                    Pin::new(
                        self.response
                            .as_mut()
                            .expect("gRPC response future consumed once")
                    )
                    .poll(cx)
                )
                .map_err(io::Error::other)?;
                if !response.status().is_success() {
                    return Poll::Ready(Err(io::Error::other(format!(
                        "gRPC transport rejected: {}",
                        response.status()
                    ))));
                }
                if let Some(status) = response
                    .headers()
                    .get("grpc-status")
                    .and_then(|v| v.to_str().ok())
                    && status != "0"
                {
                    let msg = response
                        .headers()
                        .get("grpc-message")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("");
                    return Poll::Ready(Err(io::Error::other(format!(
                        "gRPC stream failed with status {status}: {msg}"
                    ))));
                }
                self.recv = Some(response.into_body());
                self.response = None;
            }
            if !self.data_ended {
                let next = {
                    let this = self.as_mut().get_mut();
                    let recv = this.recv.as_mut().expect("gRPC response body initialized");
                    match Pin::new(&mut *recv).poll_data(cx) {
                        Poll::Ready(item) => item,
                        Poll::Pending => {
                            // We need more bytes to finish an incomplete frame
                            // (already validated <= MAX_FRAME); release held
                            // capacity for those buffered bytes so frames larger
                            // than the HTTP/2 receive window cannot stall.
                            if this.unreleased_incoming > 0 {
                                let release = std::mem::take(&mut this.unreleased_incoming);
                                let _ = recv.flow_control().release_capacity(release);
                            }
                            return Poll::Pending;
                        }
                    }
                };
                match next {
                    Some(Ok(data)) => {
                        self.incoming.extend_from_slice(&data);
                        self.unreleased_incoming += data.len();
                        continue;
                    }
                    Some(Err(error)) => return Poll::Ready(Err(io::Error::other(error))),
                    None => self.data_ended = true,
                }
            }
            if self.data_ended {
                let recv = self.recv.as_mut().expect("gRPC response body initialized");
                match ready!(Pin::new(recv).poll_trailers(cx)) {
                    Ok(Some(trailers)) => {
                        if let Some(status) =
                            trailers.get("grpc-status").and_then(|v| v.to_str().ok())
                            && status != "0"
                        {
                            let msg = trailers
                                .get("grpc-message")
                                .and_then(|v| v.to_str().ok())
                                .unwrap_or("");
                            return Poll::Ready(Err(io::Error::other(format!(
                                "gRPC stream failed with status {status}: {msg}"
                            ))));
                        }
                    }
                    Ok(None) => {}
                    Err(error) => return Poll::Ready(Err(io::Error::other(error))),
                }
                if !self.incoming.is_empty() {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "truncated gRPC frame",
                    )));
                }
                self.closed = true;
            }
        }
    }
}

impl AsyncWrite for GrpcStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.write_shutdown {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if bytes.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let n = bytes.len().min(WRITE_CHUNK);
        let framed = gun_frame_len(n);
        if self.send.capacity() < framed {
            self.send.reserve_capacity(framed);
            while self.send.capacity() < framed {
                match ready!(self.send.poll_capacity(cx)) {
                    Some(Ok(_)) => {}
                    Some(Err(error)) => return Poll::Ready(Err(io::Error::other(error))),
                    None => return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
                }
            }
        }
        let frame = gun_frame(&bytes[..n]);
        self.send
            .send_data(frame, false)
            .map_err(io::Error::other)?;
        Poll::Ready(Ok(n))
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.write_shutdown {
            self.write_shutdown = true;
            self.send
                .send_data(Bytes::new(), true)
                .map_err(io::Error::other)?;
        }
        Poll::Ready(Ok(()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    #[test]
    fn gun_framing_roundtrip_shape() {
        let frame = gun_frame(b"hello");
        assert_eq!(&frame[..7], &[0, 0, 0, 0, 7, 0x0a, 5]);
        assert_eq!(&frame[7..], b"hello");
        for size in [0, 1, 127, 128, 16383, 16384, 65536] {
            let payload = vec![0u8; size];
            assert_eq!(gun_frame_len(size), gun_frame(&payload).len(), "{size}");
        }
    }

    #[tokio::test]
    async fn gun_stream_uses_expected_path_headers_and_frames() {
        let (client, server) = tokio::io::duplex(64 * 1024);
        let server_task = tokio::spawn(async move {
            let mut connection = h2::server::handshake(server).await.unwrap();
            let (request, mut respond) = connection.accept().await.unwrap().unwrap();
            assert_eq!(request.uri().path(), "/custom/Tun");
            assert_eq!(request.uri().authority().unwrap(), "front.example");
            assert_eq!(
                request.headers()[http::header::CONTENT_TYPE],
                "application/grpc"
            );
            assert_eq!(request.headers()[http::header::USER_AGENT], "test-agent");
            let handler = tokio::spawn(async move {
                let mut body = request.into_body();
                let first = body.data().await.unwrap().unwrap();
                let first_size = first.len();
                let response = http::Response::builder().status(200).body(()).unwrap();
                let mut send = respond.send_response(response, false).unwrap();
                send.send_data(first, false).unwrap();
                body.flow_control().release_capacity(first_size).unwrap();
                while let Some(chunk) = body.data().await {
                    let chunk = chunk.unwrap();
                    let size = chunk.len();
                    send.send_data(chunk, false).unwrap();
                    body.flow_control().release_capacity(size).unwrap();
                }
                send.send_data(Bytes::new(), true).unwrap();
            });
            tokio::pin!(handler);
            loop {
                tokio::select! {
                    result = &mut handler => { result.unwrap(); break; }
                    incoming = connection.accept() => {
                        assert!(incoming.is_none(), "unexpected second gRPC stream");
                    }
                }
            }
        });
        let options = clyntis_config::GrpcOptions {
            grpc_service_name: "custom".into(),
            grpc_user_agent: "test-agent".into(),
            ..Default::default()
        };
        let mut stream = tokio::time::timeout(
            Duration::from_secs(1),
            connect(
                Box::new(client),
                "unit.example:443",
                "front.example",
                &options,
                None,
                "unit-transport",
            ),
        )
        .await
        .expect("gRPC connect must not wait for response headers")
        .unwrap();
        stream.write_all(b"hello grpc").await.unwrap();
        stream.flush().await.unwrap();
        let mut echoed = [0u8; 10];
        stream.read_exact(&mut echoed).await.unwrap();
        assert_eq!(&echoed, b"hello grpc");
        stream.shutdown().await.unwrap();
        server_task.await.unwrap();
    }

    #[test]
    fn pool_reuses_idle_and_matches_mihomo_thresholds() {
        let mut options = clyntis_config::GrpcOptions {
            max_connections: 2,
            min_streams: 2,
            ..Default::default()
        };
        assert!(reuse_least_loaded(0, 1, &options));
        assert!(reuse_least_loaded(1, 1, &options));
        assert!(!reuse_least_loaded(2, 1, &options));
        assert!(reuse_least_loaded(2, 2, &options));
        options.max_connections = 0;
        options.min_streams = 0;
        options.max_streams = 3;
        assert!(reuse_least_loaded(2, 1, &options));
        assert!(!reuse_least_loaded(3, 1, &options));
    }

    #[tokio::test]
    async fn physical_connection_creation_is_serialized_per_pool() {
        let key = format!("connect-lock-{}", rand::random::<u64>());
        let first = connect_lock(&key).await;
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let (acquired_tx, mut acquired_rx) = tokio::sync::oneshot::channel();
        let task_key = key.clone();
        let task = tokio::spawn(async move {
            started_tx.send(()).unwrap();
            let _guard = connect_lock(&task_key).await;
            acquired_tx.send(()).unwrap();
        });
        started_rx.await.unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(20), &mut acquired_rx)
                .await
                .is_err(),
            "a second physical connection entered the same pool concurrently"
        );
        drop(first);
        tokio::time::timeout(Duration::from_secs(1), acquired_rx)
            .await
            .unwrap()
            .unwrap();
        task.await.unwrap();
    }

    /// Tests that inspect the process-wide pool, which `reset_pool` clears.
    static POOL_TESTS: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    /// A gRPC stream over an in-memory link whose server accepts one
    /// stream and then either keeps serving the connection or stops reading
    /// it, as a link that died without a reset looks.
    async fn pooled_stream(
        identity: &str,
        options: &clyntis_config::GrpcOptions,
        answer: bool,
    ) -> (BoxStream, tokio::task::JoinHandle<()>) {
        let (client, server) = tokio::io::duplex(64 * 1024);
        let server = tokio::spawn(async move {
            let mut connection = h2::server::handshake(server).await.unwrap();
            let _stream = connection.accept().await.unwrap().unwrap();
            if answer {
                while connection.accept().await.is_some() {}
            } else {
                std::future::pending::<()>().await;
            }
        });
        let stream = connect(
            Box::new(client),
            "unit.example:443",
            "front.example",
            options,
            None,
            identity,
        )
        .await
        .unwrap();
        (stream, server)
    }

    #[tokio::test(start_paused = true)]
    async fn unanswered_ping_drops_the_pooled_connection_and_its_streams() {
        let _pool = POOL_TESTS.lock().await;
        let identity = format!("ping-{}", rand::random::<u64>());
        let options = clyntis_config::GrpcOptions {
            ping_interval: 1,
            ..Default::default()
        };
        let pool_key = key(
            &identity,
            "unit.example:443",
            "front.example",
            &options,
            false,
        );
        let (mut stream, server) = pooled_stream(&identity, &options, false).await;
        assert!(pooled(&pool_key, &options).is_some());
        // First ping after 1 s, given up 5 s later.
        tokio::time::sleep(Duration::from_secs(7)).await;
        assert!(
            pooled(&pool_key, &options).is_none(),
            "new streams would still join the dead connection"
        );
        let read = tokio::time::timeout(Duration::from_secs(1), stream.read(&mut [0; 8])).await;
        assert!(
            matches!(read, Ok(Err(_)) | Ok(Ok(0))),
            "a stream on the dropped connection kept waiting: {read:?}"
        );
        server.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn answered_pings_keep_the_connection_pooled() {
        let _pool = POOL_TESTS.lock().await;
        let identity = format!("ping-ok-{}", rand::random::<u64>());
        let options = clyntis_config::GrpcOptions {
            ping_interval: 1,
            ..Default::default()
        };
        let pool_key = key(
            &identity,
            "unit.example:443",
            "front.example",
            &options,
            false,
        );
        let (_stream, server) = pooled_stream(&identity, &options, true).await;
        tokio::time::sleep(Duration::from_secs(30)).await;
        assert!(pooled(&pool_key, &options).is_some());
        server.abort();
    }

    #[tokio::test]
    async fn reset_pool_makes_new_streams_dial_afresh() {
        let _pool = POOL_TESTS.lock().await;
        let identity = format!("reset-{}", rand::random::<u64>());
        let options = clyntis_config::GrpcOptions::default();
        let pool_key = key(
            &identity,
            "unit.example:443",
            "front.example",
            &options,
            false,
        );
        let (_stream, server) = pooled_stream(&identity, &options, true).await;
        assert!(pooled(&pool_key, &options).is_some());
        reset_pool();
        assert!(pooled(&pool_key, &options).is_none());
        server.abort();
    }

    #[tokio::test]
    async fn large_upload_obeys_h2_flow_control() {
        let (client, server) = tokio::io::duplex(512 * 1024);
        let server_task = tokio::spawn(async move {
            let mut connection = h2::server::handshake(server).await.unwrap();
            let (request, mut respond) = connection.accept().await.unwrap().unwrap();
            let handler = tokio::spawn(async move {
                let mut body = request.into_body();
                let response = http::Response::builder().status(200).body(()).unwrap();
                let mut send = respond.send_response(response, false).unwrap();
                let mut received = 0;
                while let Some(chunk) = body.data().await {
                    let chunk = chunk.unwrap();
                    let size = chunk.len();
                    received += size;
                    body.flow_control().release_capacity(size).unwrap();
                }
                send.send_data(Bytes::new(), true).unwrap();
                received
            });
            tokio::pin!(handler);
            loop {
                tokio::select! {
                    result = &mut handler => { break result.unwrap(); }
                    incoming = connection.accept() => {
                        assert!(incoming.is_none(), "unexpected second gRPC stream");
                    }
                }
            }
        });
        let options = clyntis_config::GrpcOptions::default();
        let mut stream = connect(
            Box::new(client),
            "flow.example:443",
            "flow.example",
            &options,
            None,
            "flow-control-test",
        )
        .await
        .unwrap();
        let payload: Vec<_> = (0..256 * 1024).map(|index| (index % 251) as u8).collect();
        stream.write_all(&payload).await.unwrap();
        stream.shutdown().await.unwrap();
        let framed_size = server_task.await.unwrap();
        assert!(framed_size > payload.len());
    }

    #[tokio::test]
    async fn large_download_frame_completes_under_h2_flow_control_and_rejects_oversized() {
        let large_payload: Vec<u8> = (0..128 * 1024).map(|i| (i % 251) as u8).collect();
        let expected = large_payload.clone();
        let (client, server) = tokio::io::duplex(256 * 1024);
        let (done_tx, mut done_rx) = tokio::sync::oneshot::channel();
        let server_task = tokio::spawn(async move {
            let mut connection = h2::server::handshake(server).await.unwrap();
            let (_request, mut respond) = connection.accept().await.unwrap().unwrap();
            let handler = tokio::spawn(async move {
                let response = http::Response::builder().status(200).body(()).unwrap();
                let mut send = respond.send_response(response, false).unwrap();
                let mut combined = gun_frame(&expected).to_vec();
                combined.extend_from_slice(&gun_frame(b"after"));
                let mut offset = 0;
                while offset < combined.len() {
                    let want = (combined.len() - offset).min(16 * 1024);
                    send.reserve_capacity(want);
                    let cap = loop {
                        if send.capacity() > 0 {
                            break send.capacity().min(combined.len() - offset);
                        }
                        std::future::poll_fn(|cx| send.poll_capacity(cx))
                            .await
                            .unwrap()
                            .unwrap();
                    };
                    send.send_data(
                        Bytes::copy_from_slice(&combined[offset..offset + cap]),
                        false,
                    )
                    .unwrap();
                    offset += cap;
                }
                // Follow with an oversized frame header (> MAX_FRAME).
                let mut oversized = vec![0u8];
                oversized.extend_from_slice(&((MAX_FRAME + 1) as u32).to_be_bytes());
                send.reserve_capacity(oversized.len());
                while send.capacity() < oversized.len() {
                    std::future::poll_fn(|cx| send.poll_capacity(cx))
                        .await
                        .unwrap()
                        .unwrap();
                }
                send.send_data(Bytes::from(oversized), true).unwrap();
            });
            tokio::pin!(handler);
            let mut handler_done = false;
            loop {
                tokio::select! {
                    result = &mut handler, if !handler_done => {
                        result.unwrap();
                        handler_done = true;
                    }
                    _ = &mut done_rx, if handler_done => break,
                    incoming = connection.accept() => {
                        assert!(incoming.is_none());
                    }
                }
            }
        });
        let options = clyntis_config::GrpcOptions::default();
        let mut stream = connect(
            Box::new(client),
            "large-dl.example:443",
            "large-dl.example",
            &options,
            None,
            "large-dl-test",
        )
        .await
        .unwrap();
        let mut received = vec![0u8; large_payload.len() + 5];
        tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut received))
            .await
            .expect("large gRPC frame deadlocked against H2 flow control")
            .unwrap();
        assert_eq!(&received[..large_payload.len()], &large_payload[..]);
        assert_eq!(&received[large_payload.len()..], b"after");
        let err = stream.read(&mut [0u8; 8]).await.unwrap_err();
        assert!(err.to_string().contains("oversized"), "{err}");
        let _ = done_tx.send(());
        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn connect_lazy_skips_dial_on_pool_hit() {
        let _pool = POOL_TESTS.lock().await;
        let identity = format!("lazy-pool-{}", rand::random::<u64>());
        let options = clyntis_config::GrpcOptions::default();
        let (client, server) = tokio::io::duplex(64 * 1024);
        let server_task = tokio::spawn(async move {
            let mut connection = h2::server::handshake(server).await.unwrap();
            let mut accepted = 0usize;
            while let Some(Ok((req, mut respond))) = connection.accept().await {
                accepted += 1;
                tokio::spawn(async move {
                    let mut body = req.into_body();
                    let resp = http::Response::builder().status(200).body(()).unwrap();
                    let mut send = respond.send_response(resp, false).unwrap();
                    send.send_data(gun_frame(b"ok"), true).unwrap();
                    while body.data().await.is_some() {}
                });
                if accepted == 2 {
                    break;
                }
            }
            // Keep H2 driver running briefly until responses flush.
            while connection.accept().await.is_some() {}
        });

        let dials = Arc::new(AtomicUsize::new(0));
        let d1 = dials.clone();
        let mut s1 = connect_lazy(
            "lazy.example:443",
            "lazy.example",
            &options,
            None,
            &identity,
            move || async move {
                d1.fetch_add(1, Ordering::Relaxed);
                Ok(Box::new(client) as BoxStream)
            },
        )
        .await
        .unwrap();
        assert_eq!(dials.load(Ordering::Relaxed), 1);

        // Second stream on the same pool must NOT call dial() at all.
        let d2 = dials.clone();
        let mut s2 = connect_lazy(
            "lazy.example:443",
            "lazy.example",
            &options,
            None,
            &identity,
            move || async move {
                d2.fetch_add(1, Ordering::Relaxed);
                anyhow::bail!("dial must not be called on pool hit")
            },
        )
        .await
        .unwrap();
        assert_eq!(dials.load(Ordering::Relaxed), 1);

        let mut b1 = [0u8; 2];
        let mut b2 = [0u8; 2];
        s1.read_exact(&mut b1).await.unwrap();
        s2.read_exact(&mut b2).await.unwrap();
        assert_eq!(&b1, b"ok");
        assert_eq!(&b2, b"ok");
        // Double shutdown must be idempotent.
        s1.shutdown().await.unwrap();
        s1.shutdown().await.unwrap();
        drop(s1);
        drop(s2);
        server_task.abort();
    }

    #[tokio::test]
    async fn trailers_only_grpc_error_returns_err() {
        let (client, server) = tokio::io::duplex(16 * 1024);
        let server_task = tokio::spawn(async move {
            let mut connection = h2::server::handshake(server).await.unwrap();
            let (_req, mut respond) = connection.accept().await.unwrap().unwrap();
            let resp = http::Response::builder()
                .status(200)
                .header("content-type", "application/grpc")
                .header("grpc-status", "12")
                .header("grpc-message", "unimplemented")
                .body(())
                .unwrap();
            let _ = respond.send_response(resp, true).unwrap();
            while connection.accept().await.is_some() {}
        });
        let options = clyntis_config::GrpcOptions::default();
        let mut stream = connect(
            Box::new(client),
            "trailers-only.example:443",
            "trailers-only.example",
            &options,
            None,
            &format!("trailers-only-{}", rand::random::<u64>()),
        )
        .await
        .unwrap();
        let err = stream.read(&mut [0u8; 8]).await.unwrap_err();
        assert!(err.to_string().contains("status 12"), "{err}");
        assert!(err.to_string().contains("unimplemented"), "{err}");
        server_task.abort();
    }

    #[tokio::test]
    async fn truncated_frame_returns_unexpected_eof() {
        let (client, server) = tokio::io::duplex(16 * 1024);
        let server_task = tokio::spawn(async move {
            let mut connection = h2::server::handshake(server).await.unwrap();
            let (_req, mut respond) = connection.accept().await.unwrap().unwrap();
            let resp = http::Response::builder().status(200).body(()).unwrap();
            let mut send = respond.send_response(resp, false).unwrap();
            // Send only 3 bytes of a 5-byte gRPC frame header, then end the stream.
            send.send_data(Bytes::from_static(&[0, 0, 0]), true)
                .unwrap();
            while connection.accept().await.is_some() {}
        });
        let options = clyntis_config::GrpcOptions::default();
        let mut stream = connect(
            Box::new(client),
            "trunc.example:443",
            "trunc.example",
            &options,
            None,
            &format!("trunc-{}", rand::random::<u64>()),
        )
        .await
        .unwrap();
        let err = stream.read(&mut [0u8; 8]).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
        server_task.abort();
    }

    #[tokio::test]
    async fn multi_mode_empty_hunk_and_authority_override() {
        let (client, server) = tokio::io::duplex(64 * 1024);
        let server_task = tokio::spawn(async move {
            let mut connection = h2::server::handshake(server).await.unwrap();
            let (request, mut respond) = connection.accept().await.unwrap().unwrap();
            assert_eq!(request.uri().path(), "/svc/TunMulti");
            assert_eq!(request.uri().authority().unwrap(), "override.example");
            let resp = http::Response::builder().status(200).body(()).unwrap();
            let mut send = respond.send_response(resp, false).unwrap();
            // 1. Valid 0-byte proto3 Hunk{} / MultiHunk{}: [0, 0, 0, 0, 0].
            // 2. MultiHunk with two repeated 0x0a fields: "hello" + " world".
            let mut wire = vec![0u8, 0, 0, 0, 0];
            let multi_proto: Vec<u8> =
                [&[0x0a, 5][..], b"hello", &[0x0a, 6][..], b" world"].concat();
            wire.push(0);
            wire.extend_from_slice(&(multi_proto.len() as u32).to_be_bytes());
            wire.extend_from_slice(&multi_proto);
            send.send_data(Bytes::from(wire), true).unwrap();
            while connection.accept().await.is_some() {}
        });
        let options = clyntis_config::GrpcOptions {
            grpc_service_name: "svc".into(),
            multi_mode: true,
            authority: Some("override.example".into()),
            ..Default::default()
        };
        let mut stream = connect(
            Box::new(client),
            "origin.example:443",
            "fallback.example",
            &options,
            None,
            &format!("multi-{}", rand::random::<u64>()),
        )
        .await
        .unwrap();
        let mut out = Vec::new();
        stream.read_to_end(&mut out).await.unwrap();
        assert_eq!(out, b"hello world");
        server_task.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn stale_idle_h2_connection_is_evicted_and_redials() {
        let _pool = POOL_TESTS.lock().await;
        let identity = format!("idle-evict-{}", rand::random::<u64>());
        let options = clyntis_config::GrpcOptions {
            idle_timeout: Some(10),
            ..Default::default()
        };
        let pool_key = key(
            &identity,
            "idle.example:443",
            "idle.example",
            &options,
            false,
        );
        let dials = Arc::new(AtomicUsize::new(0));
        let mut servers = Vec::new();

        let dial_new = |dials: Arc<AtomicUsize>| {
            let (client, server) = tokio::io::duplex(64 * 1024);
            let srv = tokio::spawn(async move {
                let mut connection = h2::server::handshake(server).await.unwrap();
                while let Some(Ok((req, mut respond))) = connection.accept().await {
                    tokio::spawn(async move {
                        let mut body = req.into_body();
                        let resp = http::Response::builder().status(200).body(()).unwrap();
                        if let Ok(mut send) = respond.send_response(resp, false) {
                            let _ = send.send_data(gun_frame(b"ok"), true);
                        }
                        while body.data().await.is_some() {}
                    });
                }
            });
            let dial_fn = move || async move {
                dials.fetch_add(1, Ordering::Relaxed);
                Ok(Box::new(client) as BoxStream)
            };
            (srv, dial_fn)
        };

        let (srv1, dial1) = dial_new(dials.clone());
        servers.push(srv1);
        let mut s1 = connect_lazy(
            "idle.example:443",
            "idle.example",
            &options,
            None,
            &identity,
            dial1,
        )
        .await
        .unwrap();
        assert_eq!(dials.load(Ordering::Relaxed), 1);
        let mut buf1 = [0u8; 2];
        s1.read_exact(&mut buf1).await.unwrap();
        assert_eq!(&buf1, b"ok");
        s1.shutdown().await.unwrap();
        drop(s1);

        // Before idle_timeout elapses, the idle connection stays pooled.
        tokio::time::sleep(Duration::from_secs(5)).await;
        assert!(pooled(&pool_key, &options).is_some());

        // Once idle_timeout (10 s) elapses with 0 active streams, it is evicted cleanly.
        tokio::time::sleep(Duration::from_secs(6)).await;
        assert!(
            pooled(&pool_key, &options).is_none(),
            "stale idle H2 connection must be evicted after idle_timeout"
        );

        // Next connect_lazy dials a fresh physical connection.
        let (srv2, dial2) = dial_new(dials.clone());
        servers.push(srv2);
        let mut s2 = connect_lazy(
            "idle.example:443",
            "idle.example",
            &options,
            None,
            &identity,
            dial2,
        )
        .await
        .unwrap();
        assert_eq!(dials.load(Ordering::Relaxed), 2);
        let mut buf = [0u8; 2];
        s2.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ok");
        drop(s2);
        for srv in servers {
            srv.abort();
        }
    }

    #[tokio::test(start_paused = true)]
    async fn idle_timeout_zero_and_permit_without_stream_control_idle_behavior() {
        let _pool = POOL_TESTS.lock().await;

        // 1. idle_timeout = Some(0), permit_without_stream = false: idle connection is neither
        //    evicted by idle timeout nor pinged while active == 0.
        let id_no_permit = format!("idle-no-permit-{}", rand::random::<u64>());
        let opts_no_permit = clyntis_config::GrpcOptions {
            ping_interval: 2,
            idle_timeout: Some(0),
            permit_without_stream: false,
            ..Default::default()
        };
        let key_no_permit = key(
            &id_no_permit,
            "unit.example:443",
            "front.example",
            &opts_no_permit,
            false,
        );
        let (s1, srv1) = pooled_stream(&id_no_permit, &opts_no_permit, false).await;
        drop(s1);
        tokio::time::sleep(Duration::from_secs(120)).await;
        assert!(
            pooled(&key_no_permit, &opts_no_permit).is_some(),
            "idle_timeout=0 with permit_without_stream=false must keep idle connection alive"
        );
        srv1.abort();

        // 2. idle_timeout = Some(0), permit_without_stream = true: idle connection IS pinged
        //    even when active == 0, so an unresponsive peer is evicted on ping timeout.
        let id_permit = format!("idle-permit-{}", rand::random::<u64>());
        let opts_permit = clyntis_config::GrpcOptions {
            ping_interval: 2,
            idle_timeout: Some(0),
            permit_without_stream: true,
            ..Default::default()
        };
        let key_permit = key(
            &id_permit,
            "unit.example:443",
            "front.example",
            &opts_permit,
            false,
        );
        let (s2, srv2) = pooled_stream(&id_permit, &opts_permit, false).await;
        drop(s2);
        tokio::time::sleep(Duration::from_secs(10)).await;
        assert!(
            pooled(&key_permit, &opts_permit).is_none(),
            "permit_without_stream=true must ping idle connections and evict dead ones"
        );
        srv2.abort();
    }

    #[test]
    fn grpc_user_agent_follows_fingerprint_unless_explicitly_set() {
        let empty = clyntis_config::GrpcOptions::default();
        let jan2_2027 = 20_820 * 86_400;
        assert_eq!(
            default_user_agent(&empty, None, Some(jan2_2027)),
            "grpc-go/1.36.0"
        );
        assert_eq!(
            default_user_agent(
                &empty,
                Some(crate::tls::TlsFingerprint::Native),
                Some(jan2_2027),
            ),
            "grpc-go/1.36.0"
        );
        assert!(
            default_user_agent(
                &empty,
                Some(crate::tls::TlsFingerprint::Chrome),
                Some(jan2_2027),
            )
            .contains("Chrome/159.0.0.0")
        );
        assert!(
            default_user_agent(
                &empty,
                Some(crate::tls::TlsFingerprint::Firefox),
                Some(jan2_2027),
            )
            .contains("Firefox/162.0")
        );
        assert!(
            default_user_agent(
                &empty,
                Some(crate::tls::TlsFingerprint::Safari),
                Some(jan2_2027),
            )
            .contains("Version/26.4 Safari")
        );

        let custom = clyntis_config::GrpcOptions {
            grpc_user_agent: "custom-grpc/1.0".into(),
            ..Default::default()
        };
        assert_eq!(
            default_user_agent(
                &custom,
                Some(crate::tls::TlsFingerprint::Chrome),
                Some(jan2_2027),
            ),
            "custom-grpc/1.0"
        );

        let explicit_go = clyntis_config::GrpcOptions {
            grpc_user_agent: "grpc-go/1.36.0".into(),
            ..Default::default()
        };
        assert_eq!(
            default_user_agent(
                &explicit_go,
                Some(crate::tls::TlsFingerprint::Chrome),
                Some(jan2_2027),
            ),
            "grpc-go/1.36.0"
        );
    }

    #[test]
    fn grpc_h2_profile_caps_mobile_windows_while_preserving_browser_traits() {
        let desktop_chrome = grpc_h2_profile(Some(crate::tls::TlsFingerprint::Chrome), false);
        assert_eq!(desktop_chrome.initial_window_size, 6_291_456);
        assert_eq!(desktop_chrome.initial_connection_window_size, 15_663_105);

        let mobile_chrome = grpc_h2_profile(Some(crate::tls::TlsFingerprint::Chrome), true);
        assert_eq!(
            mobile_chrome.initial_window_size,
            COMPACT_STREAM_WINDOW_SIZE
        );
        assert_eq!(
            mobile_chrome.initial_connection_window_size,
            COMPACT_CONNECTION_WINDOW_SIZE
        );
        assert_eq!(mobile_chrome.header_table_size, Some(65_536));

        let mobile_firefox = grpc_h2_profile(Some(crate::tls::TlsFingerprint::Firefox), true);
        assert_eq!(mobile_firefox.initial_window_size, 131_072);
        assert_eq!(
            mobile_firefox.initial_connection_window_size,
            COMPACT_CONNECTION_WINDOW_SIZE
        );

        let mobile_safari = grpc_h2_profile(Some(crate::tls::TlsFingerprint::Safari), true);
        assert_eq!(mobile_safari.max_concurrent_streams, Some(100));
        assert_eq!(
            mobile_safari.initial_window_size,
            COMPACT_STREAM_WINDOW_SIZE
        );
        assert_eq!(
            mobile_safari.initial_connection_window_size,
            COMPACT_CONNECTION_WINDOW_SIZE
        );
    }
}
