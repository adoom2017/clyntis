use anyhow::{Context, Result, ensure};
use clyntis_config::Dns;
use clyntis_platform::Hooks;
use clyntis_protocol::Target;
use hickory_proto::{
    op::{Edns, Message, MessageType, OpCode, Query, ResponseCode},
    rr::{
        DNSClass, Name, RData, Record, RecordType,
        rdata::{
            A, AAAA, PTR,
            opt::{ClientSubnet, EdnsCode, EdnsOption},
        },
    },
};
use std::{
    collections::{HashMap, VecDeque},
    net::{IpAddr, SocketAddr},
    sync::{
        Arc, Mutex, RwLock,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
#[cfg(test)]
#[path = "dns_tests.rs"]
mod tests;

/// A cached response in wire form: decoded messages took ~25 times the
/// space, 16 MiB for a full cache, which the iOS tunnel cannot afford.
struct CacheEntry {
    response: Vec<u8>,
    inserted: Instant,
    expires: Instant,
    stale_expires: Instant,
    size: usize,
}
const CACHE_ENTRIES: usize = 4096;
const CACHE_BYTES: usize = 1024 * 1024;
const HOSTED_PROXY_CACHE_BYTES: usize = 128 * 1024;
/// Per-entry allocator and table overhead beyond the key and response bytes.
const CACHE_OVERHEAD: usize = 256;
/// Fallback negative cache TTL (seconds) for NODATA/NXDOMAIN responses that
/// omit an authority SOA record, so IPv4-only hosts cache negative AAAA answers.
const NEGATIVE_FALLBACK_TTL: u32 = 30;
/// Optimistic stale-while-revalidate window after a record's TTL expires.
const OPTIMISTIC_WINDOW: Duration = Duration::from_secs(3600);
/// Short-TTL RDRC-style negative cache for SERVFAIL/REFUSED responses.
const RDRC_NEGATIVE_TTL: u32 = 15;
/// Maximum idle pooled connections per server key.
const MAX_POOLED_CONNS_PER_KEY: usize = 4;
/// Maximum time an idle pooled DoH/DoT connection may sit before being discarded.
const POOL_IDLE_TTL: Duration = Duration::from_secs(45);
/// Short timeout applied when reusing a pooled DoH/DoT connection so a
/// half-open socket is discarded quickly and retried within the 5s race budget.
const POOLED_QUERY_TIMEOUT: Duration = Duration::from_millis(1500);
/// Recommended EDNS0 UDP payload size (DNS Flag Day 2020 / RFC 6891).
const EDNS0_UDP_PAYLOAD: u16 = 1232;
/// Bounded timeout for nameserver-policy servers before falling back to the
/// plain nameservers on an unverified network, preventing fast public NXDOMAIN
/// races from beating slower LAN/VPN resolvers or leaking internal names.
const POLICY_INITIAL_TIMEOUT: Duration = Duration::from_millis(1200);
/// Speculative timeout for DoH3 when `prefer-h3` is enabled on `https://`
/// upstreams, leaving headroom in the 5s race budget for HTTP/1.1 DoH fallback.
const PREFER_H3_TIMEOUT: Duration = Duration::from_secs(2);
/// Timeout for explicit `quic://` (DoQ) and `h3://` (DoH3) queries.
const QUIC_DNS_TIMEOUT: Duration = Duration::from_secs(5);
/// How long a lookup that already has IPv4 addresses waits for the AAAA
/// query sent alongside (RFC 8305's resolution delay). An AAAA query that
/// is never answered must not hold back a usable IPv4 result.
const AAAA_GRACE: Duration = Duration::from_millis(50);

fn make_edns0() -> Edns {
    let mut edns = Edns::new();
    edns.set_version(0).set_max_payload(EDNS0_UDP_PAYLOAD);
    edns
}

fn echo_edns(request: &Message, response: &mut Message) {
    if request.extensions().is_some() {
        if response.extensions().is_none() {
            response.set_edns(make_edns0());
        }
    } else {
        *response.extensions_mut() = None;
    }
}

fn parse_ecs(raw: Option<&str>) -> Option<ClientSubnet> {
    let net: ipnet::IpNet = raw?.trim().parse().ok()?;
    // RFC 7871 §6: host bits beyond source prefix length MUST be zeroed and
    // scope prefix length MUST be 0 in queries.
    Some(ClientSubnet::new(net.network(), net.prefix_len(), 0))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum LookupScope {
    Default,
    Proxy,
    Direct,
}

/// NOERROR and NXDOMAIN settle a name; other codes say only that this
/// server could not or would not answer.
fn answered(response: &Message) -> bool {
    matches!(
        response.response_code(),
        ResponseCode::NoError | ResponseCode::NXDomain
    )
}
fn cache_key(request: &Message) -> Result<Vec<u8>> {
    // Keep semantic EDNS (version, DNSSEC DO bit, ECS subnet), header flags,
    // and query name/type/class in the cache key without cloning the Message
    // or serializing a full DNS wire packet.
    let mut key = Vec::with_capacity(64);
    let flags = u8::from(request.op_code())
        | (u8::from(request.message_type() == MessageType::Response) << 4)
        | (u8::from(request.recursion_desired()) << 5)
        | (u8::from(request.checking_disabled()) << 6)
        | (u8::from(request.authentic_data()) << 7);
    key.push(flags);
    let (edns_version, dnssec_ok, ecs) = match request.extensions() {
        Some(edns) => (
            edns.version(),
            edns.flags().dnssec_ok,
            match edns.option(EdnsCode::Subnet) {
                Some(EdnsOption::Subnet(subnet)) => Some(*subnet),
                _ => None,
            },
        ),
        None => (0, false, None),
    };
    key.push(edns_version);
    key.push(u8::from(dnssec_ok));
    if let Some(subnet) = ecs {
        key.push(1);
        match subnet.addr() {
            IpAddr::V4(ip) => {
                key.push(4);
                key.extend_from_slice(&ip.octets());
            }
            IpAddr::V6(ip) => {
                key.push(6);
                key.extend_from_slice(&ip.octets());
            }
        }
        key.push(subnet.source_prefix());
    } else {
        key.push(0);
    }
    key.extend_from_slice(&(request.queries().len() as u16).to_be_bytes());
    for query in request.queries() {
        for label in query.name().iter() {
            key.push(label.len() as u8);
            key.extend(label.iter().map(u8::to_ascii_lowercase));
        }
        key.push(0);
        key.extend_from_slice(&u16::from(query.query_type()).to_be_bytes());
        key.extend_from_slice(&u16::from(query.query_class()).to_be_bytes());
    }
    Ok(key)
}
fn scoped_cache_key(request: &Message, scope: LookupScope) -> Result<Vec<u8>> {
    let mut key = cache_key(request)?;
    if scope == LookupScope::Direct {
        key.push(b'D');
    }
    Ok(key)
}
fn cache_ttl(response: &Message) -> u32 {
    if !answered(response) || response.truncated() {
        return 0;
    }
    let negative =
        response.response_code() == ResponseCode::NXDomain || response.answers().is_empty();
    let ttl = if negative {
        response
            .name_servers()
            .iter()
            .filter_map(|r| match r.data() {
                RData::SOA(soa) => Some(r.ttl().min(soa.minimum())),
                _ => None,
            })
            .min()
            .unwrap_or_else(|| {
                if response.answers().is_empty() {
                    NEGATIVE_FALLBACK_TTL
                } else {
                    0
                }
            })
    } else {
        response
            .answers()
            .iter()
            .chain(response.name_servers())
            .chain(response.additionals())
            .map(Record::ttl)
            .min()
            .unwrap_or(0)
    };
    ttl.min(3600)
}
enum CacheLookup {
    Fresh(Message),
    Stale(Message),
    Miss,
}
struct Cache {
    entries: HashMap<Vec<u8>, CacheEntry>,
    total_bytes: usize,
    max_bytes: usize,
}
impl Default for Cache {
    fn default() -> Self {
        Self::new(CACHE_BYTES)
    }
}
impl Cache {
    fn new(max_bytes: usize) -> Self {
        Self {
            entries: HashMap::new(),
            total_bytes: 0,
            max_bytes,
        }
    }
    fn evict_to_bytes(&mut self, max_bytes: usize) {
        if self.total_bytes > max_bytes {
            self.prune_expired(Instant::now());
        }
        while self.total_bytes > max_bytes {
            let Some(oldest) = self
                .entries
                .iter()
                .min_by_key(|(_, entry)| entry.inserted)
                .map(|(key, _)| key.clone())
            else {
                break;
            };
            if let Some(removed) = self.entries.remove(&oldest) {
                self.total_bytes = self.total_bytes.saturating_sub(removed.size);
            }
        }
    }
    fn set_max_bytes(&mut self, max_bytes: usize) {
        self.max_bytes = max_bytes;
        self.evict_to_bytes(max_bytes);
    }
    fn decode_entry(entry: &CacheEntry, id: u16, stale: bool, now: Instant) -> Option<Message> {
        let mut response = Message::from_vec(&entry.response).ok()?;
        response.set_id(id);
        let elapsed = now
            .saturating_duration_since(entry.inserted)
            .as_secs()
            .min(u32::MAX as u64) as u32;
        let update_ttl = |record: &mut Record| {
            if stale {
                record.set_ttl(1);
            } else {
                record.set_ttl(record.ttl().saturating_sub(elapsed));
            }
        };
        for record in response.answers_mut().iter_mut() {
            update_ttl(record);
        }
        for record in response.name_servers_mut().iter_mut() {
            update_ttl(record);
        }
        for record in response.additionals_mut().iter_mut() {
            update_ttl(record);
        }
        Some(response)
    }
    fn get(&mut self, key: &[u8], id: u16) -> CacheLookup {
        let now = Instant::now();
        let expired = match self.entries.get(key) {
            Some(entry) if entry.expires > now => {
                if let Some(response) = Self::decode_entry(entry, id, false, now) {
                    return CacheLookup::Fresh(response);
                }
                false
            }
            Some(entry) if entry.stale_expires > now => {
                if let Some(response) = Self::decode_entry(entry, id, true, now) {
                    return CacheLookup::Stale(response);
                }
                false
            }
            Some(_) => true,
            None => false,
        };
        if expired && let Some(prev) = self.entries.remove(key) {
            self.total_bytes = self.total_bytes.saturating_sub(prev.size);
        }
        CacheLookup::Miss
    }
    fn prune_expired(&mut self, now: Instant) {
        let mut removed_bytes = 0usize;
        self.entries.retain(|_, entry| {
            if entry.stale_expires > now {
                true
            } else {
                removed_bytes += entry.size;
                false
            }
        });
        self.total_bytes = self.total_bytes.saturating_sub(removed_bytes);
    }
    fn insert(&mut self, mut key: Vec<u8>, mut bytes: Vec<u8>, ttl: u32, optimistic: bool) {
        bytes.shrink_to_fit();
        key.shrink_to_fit();
        let size = key.len() + bytes.len() + CACHE_OVERHEAD;
        if let Some(prev) = self.entries.remove(&key) {
            self.total_bytes = self.total_bytes.saturating_sub(prev.size);
        }
        if size > self.max_bytes {
            return;
        }
        let now = Instant::now();
        if self.entries.len() >= CACHE_ENTRIES || self.total_bytes + size > self.max_bytes {
            self.prune_expired(now);
        }
        while self.entries.len() >= CACHE_ENTRIES || self.total_bytes + size > self.max_bytes {
            let Some(oldest) = self
                .entries
                .iter()
                .min_by_key(|(_, entry)| entry.inserted)
                .map(|(key, _)| key.clone())
            else {
                break;
            };
            if let Some(removed) = self.entries.remove(&oldest) {
                self.total_bytes = self.total_bytes.saturating_sub(removed.size);
            }
        }
        let expires = now + Duration::from_secs(ttl as u64);
        let stale_expires = if optimistic {
            expires + OPTIMISTIC_WINDOW
        } else {
            expires
        };
        self.entries.insert(
            key,
            CacheEntry {
                response: bytes,
                inserted: now,
                expires,
                stale_expires,
                size,
            },
        );
        self.total_bytes += size;
    }
}

type InflightResult = std::result::Result<Message, String>;
type InflightSlot = tokio::sync::watch::Receiver<Option<InflightResult>>;
type InflightMap = Arc<Mutex<HashMap<(u64, LookupScope, Vec<u8>), InflightSlot>>>;

struct InflightGuard {
    map: InflightMap,
    key: Option<(u64, LookupScope, Vec<u8>)>,
    tx: Option<tokio::sync::watch::Sender<Option<InflightResult>>>,
}
impl InflightGuard {
    fn finish_ok(mut self, response: &Message) {
        if let Some(key) = self.key.take() {
            self.map.lock().unwrap().remove(&key);
        }
        if let Some(tx) = self.tx.take()
            && tx.receiver_count() > 0
        {
            let _ = tx.send(Some(Ok(response.clone())));
        }
    }
    fn finish_err(mut self, error: &anyhow::Error) {
        if let Some(key) = self.key.take() {
            self.map.lock().unwrap().remove(&key);
        }
        if let Some(tx) = self.tx.take()
            && tx.receiver_count() > 0
        {
            let _ = tx.send(Some(Err(format!("{error:#}"))));
        }
    }
}
impl Drop for InflightGuard {
    fn drop(&mut self) {
        if let Some(key) = self.key.take()
            && let Ok(mut map) = self.map.lock()
        {
            map.remove(&key);
        }
    }
}

/// Fake-IP mappings up to `capacity` names; past it the least recently
/// queried name gives up its mapping. Addresses advance through the whole
/// pool before any is reused, so a client still holding an evicted address
/// reaches nothing rather than an unrelated name.
struct FakeMap {
    /// Address and the use stamp of its latest query, indexed by
    /// `usize::from(v6)` so lookups borrow `&str` directly without allocating.
    by_name: [HashMap<Arc<str>, (IpAddr, u64)>; 2],
    by_ip: HashMap<IpAddr, Arc<str>>,
    /// (address, stamp) in use order, oldest first; an entry whose stamp is
    /// no longer the name's latest is stale and skipped.
    order: VecDeque<(IpAddr, u64)>,
    stamp: u64,
    next4: u64,
    next6: u128,
    capacity: usize,
    /// Changes whenever a mapping is added or dropped, so unchanged mappings
    /// are not saved again.
    generation: u64,
}
pub const FAKE_CAPACITY: usize = 32768;
fn is_reserved_tun_fake_ip(ip: IpAddr, net4: ipnet::Ipv4Net, net6: ipnet::Ipv6Net) -> bool {
    match ip {
        IpAddr::V4(addr) => {
            let tun_v4_net = u32::from(std::net::Ipv4Addr::new(198, 18, 0, 0));
            net4.prefix_len() <= 28 && (u32::from(addr) & !3) == tun_v4_net
        }
        IpAddr::V6(addr) => {
            let tun_v6_net = u128::from(std::net::Ipv6Addr::new(
                0xfdfe, 0xdcba, 0x9876, 0, 0, 0, 0, 0,
            ));
            net6.prefix_len() <= 124 && (u128::from(addr) & !3) == tun_v6_net
        }
    }
}

impl FakeMap {
    fn new(capacity: usize) -> Self {
        Self {
            by_name: [HashMap::new(), HashMap::new()],
            by_ip: HashMap::new(),
            order: VecDeque::new(),
            stamp: 0,
            next4: 2,
            next6: 2,
            capacity,
            generation: 0,
        }
    }
    fn len(&self) -> usize {
        self.by_name[0].len() + self.by_name[1].len()
    }
    fn contains_name(&self, name: &str, v6: bool) -> bool {
        self.by_name[usize::from(v6)].contains_key(name)
    }
    fn get(&mut self, name: &str, v6: bool) -> Option<IpAddr> {
        let (ip, stamp) = self.by_name[usize::from(v6)].get_mut(name)?;
        self.stamp += 1;
        *stamp = self.stamp;
        let ip = *ip;
        self.order.push_back((ip, self.stamp));
        let cap = self.capacity.max(64);
        if self.order.len() > cap + cap / 2 {
            self.compact();
        }
        Some(ip)
    }
    fn get_by_ip(&mut self, ip: IpAddr) -> Option<String> {
        let name = self.by_ip.get(&ip)?.clone();
        if self.order.back().is_none_or(|(last_ip, _)| *last_ip != ip)
            && let Some((_, stamp)) = self.by_name[usize::from(ip.is_ipv6())].get_mut(name.as_ref())
        {
            self.stamp += 1;
            *stamp = self.stamp;
            self.order.push_back((ip, self.stamp));
            let cap = self.capacity.max(64);
            if self.order.len() > cap + cap / 2 {
                self.compact();
            }
        }
        Some(name.to_string())
    }
    fn insert(&mut self, name: Arc<str>, ip: IpAddr) {
        self.stamp += 1;
        self.generation += 1;
        self.order.push_back((ip, self.stamp));
        self.by_ip.insert(ip, Arc::clone(&name));
        self.by_name[usize::from(ip.is_ipv6())].insert(name, (ip, self.stamp));
    }
    /// Drops the least recently queried mapping.
    fn evict(&mut self) {
        while let Some((ip, stamp)) = self.order.pop_front() {
            let Some(name) = self.by_ip.get(&ip) else {
                continue;
            };
            let table = &mut self.by_name[usize::from(ip.is_ipv6())];
            if table
                .get(name.as_ref())
                .is_some_and(|entry| entry.1 == stamp)
            {
                table.remove(name.as_ref());
                self.by_ip.remove(&ip);
                self.generation += 1;
                return;
            }
        }
    }
    fn compact(&mut self) {
        let mut live: Vec<_> = self
            .by_name
            .iter()
            .flat_map(|table| table.values().copied())
            .collect();
        live.sort_by_key(|entry| entry.1);
        self.order = live.into();
    }
    /// Names and addresses, least recently queried first.
    fn export(&self) -> Vec<(String, IpAddr)> {
        let mut entries: Vec<_> = self
            .by_name
            .iter()
            .flat_map(|table| table.iter())
            .map(|(name, (ip, stamp))| (*stamp, name, *ip))
            .collect();
        entries.sort_by_key(|entry| entry.0);
        entries
            .into_iter()
            .map(|(_, name, ip)| (name.to_string(), ip))
            .collect()
    }
    /// The next unmapped address, wrapping around the pool.
    fn allocate(&mut self, net4: ipnet::Ipv4Net, net6: ipnet::Ipv6Net, v6: bool) -> Result<IpAddr> {
        for _ in 0..=self.by_ip.len() + 4 {
            let ip = if v6 {
                // Offsets 2..=size-1 (the network and the gateway are reserved).
                let last = match net6.prefix_len() {
                    0 => u128::MAX,
                    prefix => (1u128 << (128 - prefix)) - 1,
                };
                ensure!(last >= 2, "fake-IP v6 pool exhausted");
                if self.next6 > last {
                    self.next6 = 2;
                }
                let addr = std::net::Ipv6Addr::from(u128::from(net6.network()) + self.next6);
                self.next6 += 1;
                IpAddr::V6(addr)
            } else {
                // Offsets 2..=size-2, also leaving out the broadcast address.
                let last = (1u64 << (32 - net4.prefix_len())).saturating_sub(2);
                ensure!(last >= 2, "fake-IP v4 pool exhausted");
                if self.next4 > last {
                    self.next4 = 2;
                }
                let addr = std::net::Ipv4Addr::from(
                    u32::try_from(u64::from(u32::from(net4.network())) + self.next4)
                        .context("fake-IP v4 pool exhausted")?,
                );
                self.next4 += 1;
                IpAddr::V4(addr)
            };
            if is_reserved_tun_fake_ip(ip, net4, net6) {
                continue;
            }
            if !self.by_ip.contains_key(&ip) {
                return Ok(ip);
            }
        }
        anyhow::bail!("fake-IP pool exhausted")
    }
}
type HandshakeResult = std::result::Result<(), String>;
type HandshakeSlot = tokio::sync::watch::Receiver<Option<HandshakeResult>>;

struct ConnPoolState<T> {
    conns: HashMap<String, VecDeque<(T, Instant)>>,
    inflight: HashMap<String, HandshakeSlot>,
}

impl<T> Default for ConnPoolState<T> {
    fn default() -> Self {
        Self {
            conns: HashMap::new(),
            inflight: HashMap::new(),
        }
    }
}

struct HandshakeGuard<T> {
    state: Arc<Mutex<ConnPoolState<T>>>,
    key: Option<String>,
    tx: Option<tokio::sync::watch::Sender<Option<HandshakeResult>>>,
}

impl<T> HandshakeGuard<T> {
    fn finish_ok(mut self) {
        if let Some(key) = self.key.take() {
            self.state.lock().unwrap().inflight.remove(&key);
        }
        if let Some(tx) = self.tx.take()
            && tx.receiver_count() > 0
        {
            let _ = tx.send(Some(Ok(())));
        }
    }

    fn finish_err(mut self, error: &anyhow::Error) {
        if let Some(key) = self.key.take() {
            self.state.lock().unwrap().inflight.remove(&key);
        }
        if let Some(tx) = self.tx.take()
            && tx.receiver_count() > 0
        {
            let _ = tx.send(Some(Err(format!("{error:#}"))));
        }
    }
}

impl<T> Drop for HandshakeGuard<T> {
    fn drop(&mut self) {
        if let Some(key) = self.key.take()
            && let Ok(mut state) = self.state.lock()
        {
            state.inflight.remove(&key);
        }
    }
}

enum AcquireConn<T> {
    Conn(T),
    Lead(HandshakeGuard<T>),
    Wait(HandshakeSlot),
}

struct ConnPool<T> {
    state: Arc<Mutex<ConnPoolState<T>>>,
}

impl<T> Default for ConnPool<T> {
    fn default() -> Self {
        Self {
            state: Arc::new(Mutex::new(ConnPoolState::default())),
        }
    }
}

impl<T> ConnPool<T> {
    fn pop_fresh_from_queue(
        queue: &mut VecDeque<(T, Instant)>,
        now: Instant,
        expired: &mut Vec<T>,
    ) -> Option<T> {
        while let Some((_, pushed_at)) = queue.front() {
            if now.saturating_duration_since(*pushed_at) > POOL_IDLE_TTL {
                if let Some((conn, _)) = queue.pop_front() {
                    expired.push(conn);
                }
            } else {
                break;
            }
        }
        while let Some((conn, pushed_at)) = queue.pop_back() {
            if now.saturating_duration_since(pushed_at) <= POOL_IDLE_TTL {
                return Some(conn);
            }
            expired.push(conn);
        }
        None
    }

    #[cfg(test)]
    fn pop(&self, key: &str) -> Option<T> {
        self.pop_at(key, Instant::now())
    }

    #[cfg(test)]
    fn pop_at(&self, key: &str, now: Instant) -> Option<T> {
        let mut expired = Vec::new();
        let conn = {
            let mut state = self.state.lock().unwrap();
            let conn = state
                .conns
                .get_mut(key)
                .and_then(|queue| Self::pop_fresh_from_queue(queue, now, &mut expired));
            if state.conns.get(key).is_some_and(VecDeque::is_empty) {
                state.conns.remove(key);
            }
            conn
        };
        drop(expired);
        conn
    }

    fn push(&self, key: &str, conn: T) {
        self.push_at(key, conn, Instant::now());
    }

    fn push_at(&self, key: &str, conn: T, at: Instant) {
        let evicted = {
            let mut state = self.state.lock().unwrap();
            if let Some(queue) = state.conns.get_mut(key) {
                let evicted = (queue.len() >= MAX_POOLED_CONNS_PER_KEY)
                    .then(|| queue.pop_front().map(|(c, _)| c))
                    .flatten();
                queue.push_back((conn, at));
                evicted
            } else {
                let mut queue = VecDeque::with_capacity(1);
                queue.push_back((conn, at));
                state.conns.insert(key.to_owned(), queue);
                None
            }
        };
        drop(evicted);
    }

    /// Atomically pops a non-expired idle pooled connection or claims/joins the
    /// per-server cold-handshake singleflight slot so concurrent bursts share
    /// one TLS handshake.
    fn pop_or_enter_handshake(&self, key: &str) -> AcquireConn<T> {
        self.pop_or_enter_handshake_at(key, Instant::now())
    }

    fn pop_or_enter_handshake_at(&self, key: &str, now: Instant) -> AcquireConn<T> {
        let mut expired = Vec::new();
        let acquired = {
            let mut state = self.state.lock().unwrap();
            let conn = state
                .conns
                .get_mut(key)
                .and_then(|queue| Self::pop_fresh_from_queue(queue, now, &mut expired));
            if state.conns.get(key).is_some_and(VecDeque::is_empty) {
                state.conns.remove(key);
            }
            if let Some(conn) = conn {
                AcquireConn::Conn(conn)
            } else if let Some(rx) = state.inflight.get(key) {
                AcquireConn::Wait(rx.clone())
            } else {
                let (tx, rx) = tokio::sync::watch::channel(None);
                let owned = key.to_owned();
                state.inflight.insert(owned.clone(), rx);
                AcquireConn::Lead(HandshakeGuard {
                    state: Arc::clone(&self.state),
                    key: Some(owned),
                    tx: Some(tx),
                })
            }
        };
        drop(expired);
        acquired
    }

    /// Discards idle pooled connections without disturbing in-flight handshakes.
    fn clear_idle(&self) {
        let drained: Vec<_> = {
            let mut state = self.state.lock().unwrap();
            state.conns.drain().map(|(_, queue)| queue).collect()
        };
        drop(drained);
    }

    fn clear(&self) {
        let drained: Vec<_> = {
            let mut state = self.state.lock().unwrap();
            state.inflight.clear();
            state.conns.drain().map(|(_, queue)| queue).collect()
        };
        drop(drained);
    }

    #[cfg(test)]
    fn len_for(&self, key: &str) -> usize {
        self.state
            .lock()
            .unwrap()
            .conns
            .get(key)
            .map_or(0, VecDeque::len)
    }
}

enum DohConn {
    Http1 {
        sender: hyper::client::conn::http1::SendRequest<http_body_util::Full<bytes::Bytes>>,
        _driver: tokio_util::task::AbortOnDropHandle<std::result::Result<(), hyper::Error>>,
    },
    Http2(clyntis_protocol::tls::Doh2Conn),
}

pub struct Resolver {
    pub config: Dns,
    hooks: Hooks,
    clock: Arc<clyntis_protocol::tls::Clock>,
    ecs: Option<ClientSubnet>,
    cache: Arc<Mutex<Cache>>,
    proxy_cache: Arc<Mutex<Cache>>,
    proxy_cache_bytes: AtomicUsize,
    cache_epoch: Arc<AtomicU64>,
    inflight: InflightMap,
    fake: Mutex<FakeMap>,
    policy: Arc<RwLock<DnsPolicy>>,
    /// Whether each nameserver-policy server list answered on this network;
    /// forgotten with the cache when the network changes.
    reachable: Arc<Mutex<HashMap<Vec<String>, bool>>>,
    doh_pool: Arc<ConnPool<DohConn>>,
    dot_pool: Arc<ConnPool<clyntis_protocol::BoxStream>>,
    tailnet: RwLock<Option<TailnetNames>>,
    route_direct: Arc<RwLock<Option<RouteDirectFn>>>,
    adblock: RwLock<Option<Arc<crate::adblock::Filter>>>,
    /// Kept across resource refreshes so counts survive list updates.
    pub(crate) adblock_stats: Arc<crate::adblock::Stats>,
    configured: AtomicBool,
}
/// MagicDNS names of the running Tailscale proxies.
pub type TailnetNames = Arc<dyn Fn(&str) -> Option<IpAddr> + Send + Sync>;
/// Optional route classifier used when `dns.respect-rules` is enabled.
/// Returns `Some(true)` if the domain routes `DIRECT`, `Some(false)` if it
/// routes via a proxy, or `None` if undecided.
pub type RouteDirectFn = Arc<dyn Fn(&str) -> Option<bool> + Send + Sync>;
#[derive(Clone, Default)]
struct DnsPolicy {
    hosts: HashMap<String, clyntis_config::Strings>,
    wildcard_hosts: Vec<(clyntis_config::rule::Matcher, clyntis_config::Strings)>,
    nameservers: Vec<(clyntis_config::rule::Matcher, Vec<String>)>,
    filters: Vec<clyntis_config::rule::Matcher>,
    fallback_domains: Vec<clyntis_config::rule::Matcher>,
    fallback_geosites: Vec<clyntis_config::rule::Matcher>,
    fallback_ipcidrs: Vec<ipnet::IpNet>,
    fallback_geoip: Option<clyntis_config::rule::Matcher>,
}
fn system_hosts_path() -> std::path::PathBuf {
    #[cfg(windows)]
    {
        let root = std::env::var_os("SystemRoot")
            .unwrap_or_else(|| std::ffi::OsString::from(r"C:\Windows"));
        std::path::PathBuf::from(root)
            .join("System32")
            .join("drivers")
            .join("etc")
            .join("hosts")
    }
    #[cfg(not(windows))]
    {
        std::path::PathBuf::from("/etc/hosts")
    }
}
fn parse_hosts_file(content: &str) -> std::collections::BTreeMap<String, clyntis_config::Strings> {
    let mut grouped: std::collections::BTreeMap<String, Vec<String>> =
        std::collections::BTreeMap::new();
    for line in content.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let mut parts = line.split_ascii_whitespace();
        let Some(ip_str) = parts.next() else {
            continue;
        };
        let Ok(ip) = ip_str.parse::<IpAddr>() else {
            continue;
        };
        let ip_canonical = ip.to_string();
        for name in parts {
            let host = name.trim_end_matches('.').to_ascii_lowercase();
            if host.is_empty() {
                continue;
            }
            let list = grouped.entry(host).or_default();
            if !list.contains(&ip_canonical) {
                list.push(ip_canonical.clone());
            }
        }
    }
    grouped
        .into_iter()
        .map(|(host, mut ips)| {
            let value = if ips.len() == 1 {
                clyntis_config::Strings::One(ips.pop().unwrap())
            } else {
                clyntis_config::Strings::Many(ips)
            };
            (host, value)
        })
        .collect()
}
fn load_system_hosts() -> std::collections::BTreeMap<String, clyntis_config::Strings> {
    let path = system_hosts_path();
    match std::fs::read_to_string(&path) {
        Ok(content) => parse_hosts_file(&content),
        Err(error) => {
            tracing::debug!(path = %path.display(), %error, "unable to load system hosts file");
            std::collections::BTreeMap::new()
        }
    }
}
fn compile_fallback_static(
    filter: &clyntis_config::FallbackFilter,
) -> (Vec<clyntis_config::rule::Matcher>, Vec<ipnet::IpNet>) {
    let domains = filter
        .domain
        .iter()
        .filter_map(|p| clyntis_config::rule::domain_pattern(p).ok())
        .collect();
    let ipcidrs = filter
        .ipcidr
        .iter()
        .filter_map(|cidr| cidr.trim().parse::<ipnet::IpNet>().ok())
        .collect();
    (domains, ipcidrs)
}
fn compile_hosts(
    hosts: &std::collections::BTreeMap<String, clyntis_config::Strings>,
) -> (
    HashMap<String, clyntis_config::Strings>,
    Vec<(clyntis_config::rule::Matcher, clyntis_config::Strings)>,
) {
    let mut exact = HashMap::new();
    let mut wildcards = Vec::new();
    for (key, value) in hosts {
        if key.contains('*') || key.starts_with('+') {
            wildcards.push((key, value));
        } else {
            exact.insert(key.clone(), value.clone());
        }
    }
    // Longest pattern first (reverse lexicographical tie-break preserves
    // `BTreeMap::iter().max_by_key(|(k, _)| k.len())`).
    wildcards.sort_by(|(a, _), (b, _)| b.len().cmp(&a.len()).then_with(|| b.cmp(a)));
    let wildcard_hosts = wildcards
        .into_iter()
        .filter_map(|(key, value)| {
            clyntis_config::rule::domain_pattern(key)
                .ok()
                .map(|matcher| (matcher, value.clone()))
        })
        .collect();
    (exact, wildcard_hosts)
}
impl Resolver {
    pub fn new(config: Dns, hooks: Hooks) -> Self {
        Self::new_with_clock(
            config,
            hooks,
            Arc::new(clyntis_protocol::tls::Clock::default()),
        )
    }
    pub fn new_with_clock(
        config: Dns,
        hooks: Hooks,
        clock: Arc<clyntis_protocol::tls::Clock>,
    ) -> Self {
        let ecs = parse_ecs(config.ecs.as_deref());
        let filters = config
            .fake_ip_filter
            .iter()
            .filter(|p| !p.starts_with("geosite:") && !p.starts_with("rule-set:"))
            .filter_map(|p| clyntis_config::rule::domain_pattern(p).ok())
            .collect();
        let (hosts, wildcard_hosts) = if config.use_system_hosts {
            compile_hosts(&load_system_hosts())
        } else {
            Default::default()
        };
        let (fallback_domains, fallback_ipcidrs) = compile_fallback_static(&config.fallback_filter);
        Self {
            config,
            hooks,
            clock,
            ecs,
            policy: Arc::new(RwLock::new(DnsPolicy {
                hosts,
                wildcard_hosts,
                filters,
                fallback_domains,
                fallback_ipcidrs,
                ..DnsPolicy::default()
            })),
            reachable: Arc::new(Mutex::new(HashMap::new())),
            doh_pool: Arc::new(ConnPool::default()),
            dot_pool: Arc::new(ConnPool::default()),
            tailnet: RwLock::new(None),
            route_direct: Arc::new(RwLock::new(None)),
            adblock: RwLock::new(None),
            adblock_stats: Default::default(),
            configured: AtomicBool::new(false),
            cache: Arc::new(Mutex::new(Cache::default())),
            proxy_cache: Arc::new(Mutex::new(Cache::default())),
            proxy_cache_bytes: AtomicUsize::new(CACHE_BYTES),
            cache_epoch: Arc::new(AtomicU64::new(0)),
            inflight: Arc::new(Mutex::new(HashMap::new())),
            fake: Mutex::new(FakeMap::new(FAKE_CAPACITY)),
        }
    }
    fn bg_clone(&self) -> Self {
        Self {
            config: self.config.clone(),
            hooks: self.hooks.clone(),
            clock: self.clock.clone(),
            ecs: self.ecs,
            cache: Arc::clone(&self.cache),
            proxy_cache: Arc::clone(&self.proxy_cache),
            proxy_cache_bytes: AtomicUsize::new(self.proxy_cache_bytes.load(Ordering::Relaxed)),
            cache_epoch: Arc::clone(&self.cache_epoch),
            inflight: Arc::clone(&self.inflight),
            fake: Mutex::new(FakeMap::new(0)),
            policy: Arc::clone(&self.policy),
            reachable: Arc::clone(&self.reachable),
            doh_pool: Arc::clone(&self.doh_pool),
            dot_pool: Arc::clone(&self.dot_pool),
            tailnet: RwLock::new(None),
            route_direct: Arc::clone(&self.route_direct),
            adblock: RwLock::new(None),
            adblock_stats: Arc::clone(&self.adblock_stats),
            configured: AtomicBool::new(self.configured.load(Ordering::Relaxed)),
        }
    }
    pub fn clock(&self) -> Arc<clyntis_protocol::tls::Clock> {
        self.clock.clone()
    }
    pub(crate) fn is_configured(&self) -> bool {
        self.configured.load(Ordering::Relaxed)
    }
    /// Applies hosts and nameserver-policy, with `network`'s (the override
    /// for the current network) taking precedence over the global ones.
    pub fn configure(
        &self,
        hosts: &std::collections::BTreeMap<String, clyntis_config::Strings>,
        network: Option<&clyntis_config::network::NetworkOverride>,
        resources: &crate::resources::Resources,
    ) -> Result<()> {
        self.configure_with(hosts, network, resources, true)
    }
    pub(crate) fn configure_with(
        &self,
        hosts: &std::collections::BTreeMap<String, clyntis_config::Strings>,
        network: Option<&clyntis_config::network::NetworkOverride>,
        resources: &crate::resources::Resources,
        clear_cache: bool,
    ) -> Result<()> {
        *self.adblock.write().unwrap() = resources.adblock.clone();
        fn matcher(
            pattern: &str,
            resources: &crate::resources::Resources,
        ) -> Result<clyntis_config::rule::Matcher> {
            for (prefix, kind) in [("geosite:", "GEOSITE"), ("rule-set:", "RULE-SET")] {
                if let Some(tags) = pattern.strip_prefix(prefix) {
                    let nodes = tags
                        .split(',')
                        .map(|tag| {
                            resources.bind(&clyntis_config::rule::Matcher::parse_condition(
                                &format!("{kind},{tag}"),
                            )?)
                        })
                        .collect::<Result<Vec<_>>>()?;
                    return Ok(clyntis_config::rule::Matcher::Or(nodes.into()));
                }
            }
            clyntis_config::rule::domain_pattern(pattern)
        }
        // Most specific first: exact names, then longer patterns, then sets.
        fn ordered(
            policy: &std::collections::BTreeMap<String, clyntis_config::Strings>,
        ) -> Vec<(&String, &clyntis_config::Strings)> {
            let mut entries: Vec<_> = policy.iter().collect();
            entries.sort_by_key(|(key, _)| {
                std::cmp::Reverse(
                    if key.starts_with("geosite:") || key.starts_with("rule-set:") {
                        0
                    } else {
                        key.len()
                            + if key.contains('*') || key.starts_with('+') || key.starts_with('.') {
                                0
                            } else {
                                65536
                            }
                    },
                )
            });
            entries
        }
        let nameservers = network
            .map(|network| ordered(&network.nameserver_policy))
            .unwrap_or_default()
            .into_iter()
            .chain(ordered(&self.config.nameserver_policy))
            .map(|(key, value)| Ok((matcher(key, resources)?, value.values())))
            .collect::<Result<Vec<_>>>()?;
        let mut merged_hosts = if self.config.use_system_hosts {
            load_system_hosts()
        } else {
            std::collections::BTreeMap::new()
        };
        merged_hosts.extend(hosts.clone());
        if let Some(network) = network {
            merged_hosts.extend(network.hosts.clone());
        }
        let (hosts, wildcard_hosts) = compile_hosts(&merged_hosts);
        let filters = self
            .config
            .fake_ip_filter
            .iter()
            .map(|p| matcher(p, resources))
            .collect::<Result<Vec<_>>>()?;
        let (fallback_domains, fallback_ipcidrs) =
            compile_fallback_static(&self.config.fallback_filter);
        let fallback_geosites = self
            .config
            .fallback_filter
            .geosite
            .iter()
            .filter_map(|tag| {
                let cond =
                    clyntis_config::rule::Matcher::parse_condition(&format!("GEOSITE,{tag}"))
                        .ok()?;
                let bound = resources.bind(&cond).ok()?;
                if matches!(&bound, clyntis_config::rule::Matcher::Or(c) if c.is_empty()) {
                    None
                } else {
                    Some(bound)
                }
            })
            .collect();
        let fallback_geoip = if self.config.fallback_filter.geoip
            && !self.config.fallback_filter.geoip_code.is_empty()
        {
            clyntis_config::rule::Matcher::parse_condition(&format!(
                "GEOIP,{}",
                self.config.fallback_filter.geoip_code
            ))
            .ok()
            .and_then(|cond| resources.bind(&cond).ok())
            .filter(|bound| !matches!(bound, clyntis_config::rule::Matcher::Or(c) if c.is_empty()))
        } else {
            None
        };
        *self.policy.write().unwrap() = DnsPolicy {
            hosts,
            wildcard_hosts,
            nameservers,
            filters,
            fallback_domains,
            fallback_geosites,
            fallback_ipcidrs,
            fallback_geoip,
        };
        self.configured.store(true, Ordering::Relaxed);
        if clear_cache {
            self.clear_cache();
        }
        Ok(())
    }
    /// Real lookups (DIRECT dials, non-fake-ip answers) resolve tailnet names
    /// to their 100.x addresses unless hosts names the host; fake-ip answers
    /// keep the domain for rules.
    pub fn set_tailnet_names(&self, names: Option<TailnetNames>) {
        *self.tailnet.write().unwrap() = names;
    }
    /// Installs a route classifier for `dns.respect-rules` resolution.
    pub fn set_route_direct_fn(&self, f: RouteDirectFn) {
        *self.route_direct.write().unwrap() = Some(f);
    }
    fn has_route_direct_fn(&self) -> bool {
        self.route_direct.read().unwrap().is_some()
    }
    fn classify_route_direct(&self, host: &str) -> Option<bool> {
        let classifier = self.route_direct.read().unwrap().clone()?;
        classifier(host)
    }
    pub(crate) fn adblock(&self) -> Option<Arc<crate::adblock::Filter>> {
        self.adblock.read().unwrap().clone()
    }
    pub fn set_hosts(&self, hosts: &std::collections::BTreeMap<String, clyntis_config::Strings>) {
        let merged;
        let source = if self.config.use_system_hosts {
            let mut m = load_system_hosts();
            m.extend(hosts.clone());
            merged = m;
            &merged
        } else {
            hosts
        };
        let (exact, wildcard_hosts) = compile_hosts(source);
        let mut policy = self.policy.write().unwrap();
        policy.hosts = exact;
        policy.wildcard_hosts = wildcard_hosts;
    }
    fn host_values(&self, host: &str) -> Option<Vec<String>> {
        let policy = self.policy.read().unwrap();
        if policy.hosts.is_empty() && policy.wildcard_hosts.is_empty() {
            return None;
        }
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        if let Some(v) = policy.hosts.get(&host) {
            return Some(v.values());
        }
        policy
            .wildcard_hosts
            .iter()
            .find(|(m, _)| m.evaluate(&host, None, 0, "", false) == Some(true))
            .map(|(_, v)| v.values())
    }
    pub async fn lookup_proxy(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>> {
        let scope = if self.config.proxy_server_nameserver.is_empty() {
            LookupScope::Default
        } else {
            LookupScope::Proxy
        };
        self.lookup_inner(host, port, scope).await
    }
    pub async fn lookup_direct(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>> {
        let scope = if self.config.direct_nameserver.is_empty() {
            LookupScope::Default
        } else {
            LookupScope::Direct
        };
        self.lookup_inner(host, port, scope).await
    }
    fn is_fake_ip(&self, ip: IpAddr) -> bool {
        self.config.enhanced_mode == "fake-ip"
            && match ip {
                IpAddr::V4(ip) => self.config.fake_ip_range.contains(&ip),
                IpAddr::V6(ip) => self.config.fake_ip_range6.contains(&ip),
            }
    }
    pub fn original(&self, ip: IpAddr) -> Option<String> {
        if !self.is_fake_ip(ip) {
            return None;
        }
        self.fake.lock().unwrap().get_by_ip(ip)
    }
    /// An address from the fake-IP pool with no domain behind it, e.g. one a
    /// client cached before the core restarted. Dialing it can only time out.
    pub fn is_unmapped_fake(&self, ip: IpAddr) -> bool {
        self.is_fake_ip(ip) && !self.fake.lock().unwrap().by_ip.contains_key(&ip)
    }
    /// Mappings, least recently queried first.
    pub fn export_fake(&self) -> Vec<(String, IpAddr)> {
        self.fake.lock().unwrap().export()
    }
    /// Changes whenever a fake-IP mapping is added or dropped.
    pub fn fake_generation(&self) -> u64 {
        self.fake.lock().unwrap().generation
    }
    /// Keeps at most `capacity` mappings, dropping the least recently queried.
    pub fn set_fake_capacity(&self, capacity: usize) {
        let mut map = self.fake.lock().unwrap();
        map.capacity = capacity.max(1);
        while map.len() > map.capacity {
            map.evict();
        }
        drop(map);
        let proxy_bytes = if capacity < FAKE_CAPACITY {
            HOSTED_PROXY_CACHE_BYTES
        } else {
            CACHE_BYTES
        };
        self.proxy_cache_bytes.store(proxy_bytes, Ordering::Relaxed);
        self.proxy_cache.lock().unwrap().set_max_bytes(proxy_bytes);
    }
    /// Restores exported mappings, oldest first; past the capacity only the
    /// most recent are kept, while addresses still advance past all of them.
    pub fn import_fake(&self, entries: &[(String, IpAddr)]) -> Result<()> {
        ensure!(
            entries.len() <= FAKE_CAPACITY,
            "saved fake-IP capacity exceeded"
        );
        let capacity = self.fake.lock().unwrap().capacity;
        let mut map = FakeMap::new(capacity);
        let mut skipped = 0usize;
        let mut outside = 0usize;
        let mut reserved_tun = 0usize;
        for (name, ip) in entries {
            let name = name.trim_end_matches('.').to_ascii_lowercase();
            // Saved under an earlier fake-ip-range or fake-ip-range6. They
            // cannot collide with the current pool, so nothing to advance past.
            let in_pool = match ip {
                IpAddr::V4(ip) => {
                    let net = self.config.fake_ip_range;
                    net.contains(ip) && *ip != net.broadcast()
                }
                IpAddr::V6(ip) => self.config.fake_ip_range6.contains(ip),
            };
            if !in_pool {
                outside += 1;
                continue;
            }
            match ip {
                IpAddr::V4(ip) => {
                    let net = self.config.fake_ip_range;
                    let n = u64::from(u32::from(*ip)) - u64::from(u32::from(net.network()));
                    ensure!(n >= 2, "reserved fake-IP");
                    map.next4 = map.next4.max(n + 1);
                }
                IpAddr::V6(ip) => {
                    let net = self.config.fake_ip_range6;
                    let n = u128::from(*ip) - u128::from(net.network());
                    ensure!(n >= 2, "reserved fake-IP");
                    map.next6 = map
                        .next6
                        .max(n.checked_add(1).context("saved pool overflow")?);
                }
            }
            if is_reserved_tun_fake_ip(*ip, self.config.fake_ip_range, self.config.fake_ip_range6) {
                reserved_tun += 1;
                continue;
            }
            // Older versions allocated fake addresses for wire labels that
            // the upstream hostname parser cannot encode. Preserve valid
            // mappings and advance past discarded addresses so cached clients
            // cannot accidentally reach a newly assigned, unrelated hostname.
            if absolute_name(&name).is_err() {
                skipped += 1;
                continue;
            }
            ensure!(
                !map.by_ip.contains_key(ip) && !map.contains_name(&name, ip.is_ipv6()),
                "duplicate saved fake-IP"
            );
            map.insert(Arc::<str>::from(name), *ip);
        }
        while map.len() > map.capacity {
            map.evict();
        }
        map.generation = 0;
        *self.fake.lock().unwrap() = map;
        if skipped != 0 {
            tracing::warn!(
                skipped,
                "ignored unsupported hostnames in saved fake-IP cache; valid mappings retained"
            );
        }
        if outside != 0 {
            tracing::info!(
                dropped = outside,
                "dropped saved fake-IP mappings outside the configured fake-IP ranges"
            );
        }
        if reserved_tun != 0 {
            tracing::info!(
                dropped = reserved_tun,
                "dropped saved fake-IP mappings overlapping reserved TUN subnet"
            );
        }
        Ok(())
    }
    pub fn set_max_bytes(&self, max_bytes: usize) {
        self.cache.lock().unwrap().set_max_bytes(max_bytes);
    }
    /// Evicts entries down to `max_bytes` under transient memory pressure
    /// without permanently lowering the configured ceiling.
    pub fn shrink_to_bytes(&self, max_bytes: usize) {
        self.cache.lock().unwrap().evict_to_bytes(max_bytes);
        self.proxy_cache.lock().unwrap().evict_to_bytes(max_bytes);
    }
    pub fn clear_cache(&self) {
        self.cache_epoch.fetch_add(1, Ordering::AcqRel);
        self.inflight.lock().unwrap().clear();
        {
            let mut cache = self.cache.lock().unwrap();
            let max_bytes = cache.max_bytes;
            *cache = Cache::new(max_bytes);
        }
        *self.proxy_cache.lock().unwrap() =
            Cache::new(self.proxy_cache_bytes.load(Ordering::Relaxed));
        self.reachable.lock().unwrap().clear();
        self.doh_pool.clear();
        self.dot_pool.clear();
    }
    /// Clears idle pooled DoH and DoT connections without wiping DNS cache or
    /// Fake-IP mappings (e.g. on wake from sleep).
    pub fn clear_idle_pools(&self) {
        self.doh_pool.clear_idle();
        self.dot_pool.clear_idle();
    }
    #[cfg(test)]
    pub(crate) fn seed_test_cache_entry(&self) {
        self.cache.lock().unwrap().insert(
            b"test.example".to_vec(),
            b"cached-dns-response".to_vec(),
            60,
            true,
        );
    }
    #[cfg(test)]
    pub(crate) fn cache_entry_count(&self) -> usize {
        self.cache.lock().unwrap().entries.len()
    }
    pub async fn lookup(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>> {
        let scope = if (self.config.respect_rules && self.has_route_direct_fn())
            || self.config.direct_nameserver.is_empty()
        {
            LookupScope::Default
        } else {
            LookupScope::Direct
        };
        self.lookup_inner(host, port, scope).await
    }
    async fn lookup_inner(
        &self,
        host: &str,
        port: u16,
        scope: LookupScope,
    ) -> Result<Vec<SocketAddr>> {
        let mut host = host.trim_end_matches('.').to_ascii_lowercase();
        // hosts entries come first: a device's LAN address configured for one
        // network wins over its tailnet name (same short name in MagicDNS).
        for depth in 0..16 {
            let Some(values) = self.host_values(&host) else {
                break;
            };
            let ips: Vec<_> = values
                .iter()
                .filter_map(|v| v.parse::<IpAddr>().ok())
                .filter(|ip| ip.is_ipv4() || self.config.ipv6)
                .map(|ip| SocketAddr::new(ip, port))
                .collect();
            if values.iter().all(|v| v.parse::<IpAddr>().is_ok()) {
                return Ok(ips);
            }
            ensure!(
                values.len() == 1 && depth < 15,
                "invalid or cyclic hosts alias"
            );
            host = values[0].trim_end_matches('.').to_ascii_lowercase();
        }
        if scope != LookupScope::Proxy {
            let tailnet = self.tailnet.read().unwrap().clone();
            if let Some(ip) = tailnet.and_then(|names| names(&host)) {
                return Ok(vec![SocketAddr::new(ip, port)]);
            }
        }
        let host = host.as_str();
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok(vec![SocketAddr::new(ip, port)]);
        }
        let a = self.records_in(host, RecordType::A, scope);
        let aaaa = async {
            if self.config.ipv6 {
                self.records_in(host, RecordType::AAAA, scope).await
            } else {
                Ok(vec![])
            }
        };
        tokio::pin!(a, aaaa);
        let (a, aaaa) = tokio::select! {
            a = &mut a => {
                let usable = a
                    .as_ref()
                    .is_ok_and(|records| records.iter().any(|r| matches!(r.data(), RData::A(_))));
                let aaaa = if usable {
                    tokio::time::timeout(AAAA_GRACE, &mut aaaa).await.unwrap_or_else(|_| {
                        tracing::debug!(%host, "AAAA lookup still pending; using the IPv4 answer");
                        Ok(vec![])
                    })
                } else {
                    aaaa.await
                };
                (a, aaaa)
            }
            aaaa = &mut aaaa => (a.await, aaaa),
        };
        let mut addresses = vec![];
        for record in [&a, &aaaa]
            .into_iter()
            .filter_map(|result| result.as_ref().ok())
            .flatten()
        {
            match record.data() {
                RData::A(ip) => addresses.push(SocketAddr::new(IpAddr::V4(ip.0), port)),
                RData::AAAA(ip) => addresses.push(SocketAddr::new(IpAddr::V6(ip.0), port)),
                _ => {}
            }
        }
        if addresses.is_empty() {
            let mut failures = Vec::new();
            if let Err(error) = a {
                failures.push(format!("A: {error:#}"));
            }
            if let Err(error) = aaaa {
                failures.push(format!("AAAA: {error:#}"));
            }
            if failures.is_empty() {
                anyhow::bail!("DNS lookup for {host} returned no addresses");
            }
            anyhow::bail!(
                "DNS lookup for {host} returned no addresses ({})",
                failures.join("; ")
            );
        }
        Ok(addresses)
    }
    fn apply_ecs_to(&self, msg: &mut Message) {
        let Some(ecs) = self.ecs else {
            return;
        };
        let edns = msg.extensions_mut().get_or_insert_with(make_edns0);
        let has_ecs = edns.option(EdnsCode::Subnet).is_some();
        if !has_ecs || self.config.ecs_override {
            if has_ecs {
                edns.options_mut().remove(EdnsCode::Subnet);
            }
            edns.options_mut().insert(EdnsOption::Subnet(ecs));
        }
    }
    async fn records_in(
        &self,
        host: &str,
        kind: RecordType,
        scope: LookupScope,
    ) -> Result<Vec<Record>> {
        let query = Query::query(absolute_name(host)?, kind);
        let mut request = Message::new();
        request
            .set_id(uuid::Uuid::new_v4().as_u128() as u16)
            .set_recursion_desired(true)
            .set_edns(make_edns0())
            .add_query(query);
        let response = self.cached_exchange_in(&request, scope).await?;
        tracing::debug!(
            %host,
            record_type = ?kind,
            response_code = ?response.response_code(),
            answers = response.answers().len(),
            "DNS lookup response"
        );
        ensure!(
            answered(&response),
            "DNS server rejected query ({})",
            response.response_code()
        );
        Ok(response.answers().to_vec())
    }
    fn cache_store(cache: &Mutex<Cache>, key: Vec<u8>, response: &Message) -> Result<()> {
        if answered(response) {
            let ttl = cache_ttl(response);
            if ttl > 0 {
                // Encoders reserve far more than a typical answer needs.
                let bytes = response.to_vec()?;
                cache.lock().unwrap().insert(key, bytes, ttl, true);
            }
        } else if matches!(
            response.response_code(),
            ResponseCode::ServFail | ResponseCode::Refused
        ) && !response.truncated()
        {
            let bytes = response.to_vec()?;
            cache
                .lock()
                .unwrap()
                .insert(key, bytes, RDRC_NEGATIVE_TTL, false);
        }
        Ok(())
    }
    fn spawn_refresh(&self, request: &Message, key: Vec<u8>, scope: LookupScope) {
        let epoch = self.cache_epoch.load(Ordering::Acquire);
        let inflight_key = (epoch, scope, key.clone());
        let guard = {
            let mut inflight = self.inflight.lock().unwrap();
            if inflight.contains_key(&inflight_key) {
                return;
            }
            let (tx, rx) = tokio::sync::watch::channel(None);
            inflight.insert(inflight_key.clone(), rx);
            InflightGuard {
                map: Arc::clone(&self.inflight),
                key: Some(inflight_key),
                tx: Some(tx),
            }
        };
        let bg = self.bg_clone();
        let req = request.clone();
        tokio::spawn(async move {
            let cache = if scope == LookupScope::Proxy {
                &bg.proxy_cache
            } else {
                &bg.cache
            };
            let result = bg.exchange_for_scope(&req, scope).await;
            match result {
                Ok(response) => {
                    if bg.cache_epoch.load(Ordering::Acquire) == epoch
                        && let Err(error) = Self::cache_store(cache, key, &response)
                    {
                        guard.finish_err(&error);
                    } else {
                        guard.finish_ok(&response);
                    }
                }
                Err(error) => {
                    guard.finish_err(&error);
                }
            }
        });
    }
    async fn cached_exchange(&self, request: &Message) -> Result<Message> {
        self.cached_exchange_in(request, LookupScope::Default).await
    }
    async fn cached_exchange_in(&self, request: &Message, scope: LookupScope) -> Result<Message> {
        let mut owned;
        let request = if self.ecs.is_some() {
            owned = request.clone();
            self.apply_ecs_to(&mut owned);
            &owned
        } else {
            request
        };
        let cache = if scope == LookupScope::Proxy {
            &self.proxy_cache
        } else {
            &self.cache
        };
        let key = scoped_cache_key(request, scope)?;
        loop {
            let epoch = self.cache_epoch.load(Ordering::Acquire);
            match cache.lock().unwrap().get(&key, request.id()) {
                CacheLookup::Fresh(response) => return Ok(response),
                CacheLookup::Stale(response) => {
                    self.spawn_refresh(request, key, scope);
                    return Ok(response);
                }
                CacheLookup::Miss => {}
            }
            let inflight_key = (epoch, scope, key.clone());
            let role = {
                let mut inflight = self.inflight.lock().unwrap();
                if let Some(rx) = inflight.get(&inflight_key) {
                    Err(rx.clone())
                } else {
                    // Re-check cache under the inflight lock so a leader that
                    // just stored into cache and removed its slot cannot race
                    // with a new caller and trigger a duplicate upstream query.
                    match cache.lock().unwrap().get(&key, request.id()) {
                        CacheLookup::Fresh(response) => return Ok(response),
                        CacheLookup::Stale(response) => {
                            drop(inflight);
                            self.spawn_refresh(request, key, scope);
                            return Ok(response);
                        }
                        CacheLookup::Miss => {}
                    }
                    let (tx, rx) = tokio::sync::watch::channel(None);
                    inflight.insert(inflight_key.clone(), rx);
                    Ok(InflightGuard {
                        map: Arc::clone(&self.inflight),
                        key: Some(inflight_key),
                        tx: Some(tx),
                    })
                }
            };
            match role {
                Ok(guard) => {
                    let result = self.exchange_for_scope(request, scope).await;
                    match result {
                        Ok(response) => {
                            if self.cache_epoch.load(Ordering::Acquire) == epoch
                                && let Err(error) = Self::cache_store(cache, key, &response)
                            {
                                guard.finish_err(&error);
                                return Err(error);
                            }
                            guard.finish_ok(&response);
                            return Ok(response);
                        }
                        Err(error) => {
                            guard.finish_err(&error);
                            return Err(error);
                        }
                    }
                }
                Err(mut rx) => loop {
                    if let Some(result) = rx.borrow_and_update().clone() {
                        return match result {
                            Ok(mut response) => {
                                response.set_id(request.id());
                                Ok(response)
                            }
                            Err(error) => Err(anyhow::anyhow!(error)),
                        };
                    }
                    if rx.changed().await.is_err() {
                        if let Some(result) = rx.borrow_and_update().clone() {
                            return match result {
                                Ok(mut response) => {
                                    response.set_id(request.id());
                                    Ok(response)
                                }
                                Err(error) => Err(anyhow::anyhow!(error)),
                            };
                        }
                        // Leader was cancelled before finishing; retry.
                        break;
                    }
                },
            }
        }
    }
    async fn exchange_for_scope(&self, request: &Message, scope: LookupScope) -> Result<Message> {
        match scope {
            LookupScope::Proxy => {
                self.race(&self.config.proxy_server_nameserver, request)
                    .await
            }
            LookupScope::Direct => self.exchange_direct(request).await,
            LookupScope::Default => self.exchange(request).await,
        }
    }
    fn query_host(request: &Message) -> String {
        request
            .queries()
            .first()
            .map(|q| {
                q.name()
                    .to_ascii()
                    .trim_end_matches('.')
                    .to_ascii_lowercase()
            })
            .unwrap_or_default()
    }
    fn policy_servers_for(&self, host: &str) -> Option<Vec<String>> {
        self.policy
            .read()
            .unwrap()
            .nameservers
            .iter()
            .find(|(m, _)| m.evaluate(host, None, 0, "", false) == Some(true))
            .map(|(_, v)| v.clone())
    }
    fn matches_fallback_domain(&self, host: &str) -> bool {
        let policy = self.policy.read().unwrap();
        policy
            .fallback_domains
            .iter()
            .chain(policy.fallback_geosites.iter())
            .any(|m| m.evaluate(host, None, 0, "", false) == Some(true))
    }
    fn response_triggers_fallback(&self, response: &Message) -> bool {
        let policy = self.policy.read().unwrap();
        let check_geoip = self.config.fallback_filter.geoip && policy.fallback_geoip.is_some();
        if policy.fallback_ipcidrs.is_empty() && !check_geoip {
            return false;
        }
        for record in response.answers() {
            let ip = match record.data() {
                RData::A(ip) => IpAddr::V4(ip.0),
                RData::AAAA(ip) => IpAddr::V6(ip.0),
                _ => continue,
            };
            if policy.fallback_ipcidrs.iter().any(|net| net.contains(&ip)) {
                return true;
            }
            if check_geoip
                && let Some(geoip) = &policy.fallback_geoip
                && geoip.evaluate("", Some(ip), 0, "", false) != Some(true)
            {
                return true;
            }
        }
        false
    }
    async fn exchange_direct(&self, request: &Message) -> Result<Message> {
        let host = Self::query_host(request);
        if let Some(servers) = self.policy_servers_for(&host) {
            return self.exchange_policy(&host, &servers, request).await;
        }
        self.race(&self.config.direct_nameserver, request).await
    }
    async fn exchange(&self, request: &Message) -> Result<Message> {
        let host = Self::query_host(request);
        if let Some(servers) = self.policy_servers_for(&host) {
            return self.exchange_policy(&host, &servers, request).await;
        }
        if self.config.respect_rules
            && let Some(is_direct) = self.classify_route_direct(&host)
        {
            if is_direct {
                let servers = if self.config.direct_nameserver.is_empty() {
                    &self.config.nameserver
                } else {
                    &self.config.direct_nameserver
                };
                return self.race(servers, request).await;
            }
            let servers = if self.config.fallback.is_empty() {
                &self.config.nameserver
            } else {
                &self.config.fallback
            };
            return self.race(servers, request).await;
        }
        if self.config.fallback.is_empty() {
            return self.race(&self.config.nameserver, request).await;
        }
        if self.matches_fallback_domain(&host) {
            return self.race(&self.config.fallback, request).await;
        }
        let primary = match self.race(&self.config.nameserver, request).await {
            Ok(response) => response,
            Err(error) => {
                return self
                    .race(&self.config.fallback, request)
                    .await
                    .map_err(|fb| fb.context(error));
            }
        };
        if self.response_triggers_fallback(&primary) {
            match self.race(&self.config.fallback, request).await {
                Ok(fallback) => return Ok(fallback),
                Err(error) => {
                    tracing::debug!(
                        %host,
                        error = %error,
                        "fallback DNS upstream failed; using primary response"
                    );
                }
            }
        }
        Ok(primary)
    }
    /// A policy server is often only reachable on one network (a home LAN
    /// resolver): away from it its names must still resolve, through the
    /// plain nameservers, without waiting out its timeout on every lookup.
    /// Wait for reachable or unverified policy servers alone (up to a bounded
    /// timeout) before falling back so internal names are not leaked and slow
    /// LAN/VPN resolvers are never beaten by a fast public NXDOMAIN.
    async fn exchange_policy(
        &self,
        host: &str,
        servers: &[String],
        request: &Message,
    ) -> Result<Message> {
        let mark = |reachable: bool| {
            let previous = self
                .reachable
                .lock()
                .unwrap()
                .insert(servers.to_vec(), reachable);
            if !reachable && previous != Some(false) {
                tracing::info!(
                    host,
                    servers = ?servers,
                    "[DNS] policy nameservers unreachable on this network; falling back to nameserver"
                );
            }
        };
        let state = self.reachable.lock().unwrap().get(servers).copied();
        match state {
            Some(true) => match self.race(servers, request).await {
                Ok(response) => Ok(response),
                Err(error) => {
                    mark(false);
                    self.race(&self.config.nameserver, request)
                        .await
                        .map_err(|fallback| fallback.context(error))
                }
            },
            None => match tokio::time::timeout(POLICY_INITIAL_TIMEOUT, self.race(servers, request))
                .await
            {
                Ok(Ok(response)) => {
                    mark(true);
                    Ok(response)
                }
                Ok(Err(error)) => {
                    mark(false);
                    self.race(&self.config.nameserver, request)
                        .await
                        .map_err(|fallback| fallback.context(error))
                }
                Err(_) => {
                    let error = anyhow::anyhow!(
                        "policy nameservers timed out after {POLICY_INITIAL_TIMEOUT:?}"
                    );
                    mark(false);
                    self.race(&self.config.nameserver, request)
                        .await
                        .map_err(|fallback| fallback.context(error))
                }
            },
            Some(false) => {
                let policy =
                    tokio::time::timeout(POLICY_INITIAL_TIMEOUT, self.race(servers, request));
                let fallback = self.race(&self.config.nameserver, request);
                tokio::pin!(policy, fallback);
                tokio::select! {
                    biased;
                    result = &mut policy => match result {
                        Ok(Ok(response)) => {
                            mark(true);
                            Ok(response)
                        }
                        Ok(Err(error)) => {
                            fallback.await.map_err(|fallback| fallback.context(error))
                        }
                        Err(_) => {
                            let error = anyhow::anyhow!(
                                "policy nameservers timed out after {POLICY_INITIAL_TIMEOUT:?}"
                            );
                            fallback.await.map_err(|fallback| fallback.context(error))
                        }
                    },
                    result = &mut fallback => match result {
                        Ok(response) if response.response_code() != ResponseCode::NXDomain => {
                            Ok(response)
                        }
                        Ok(nxdomain) => match policy.await {
                            Ok(Ok(response)) => {
                                mark(true);
                                Ok(response)
                            }
                            _ => Ok(nxdomain),
                        },
                        Err(fallback_err) => match policy.await {
                            Ok(Ok(response)) => {
                                mark(true);
                                Ok(response)
                            }
                            Ok(Err(error)) => Err(error.context(fallback_err)),
                            Err(_) => Err(fallback_err),
                        },
                    },
                }
            }
        }
    }
    /// Asks every upstream at once and takes the first answer: trying them
    /// in turn left a lookup waiting out each silent server first. A server
    /// that refuses or fails the query (SERVFAIL, REFUSED, ...) does not end
    /// the race: a broken upstream answers fastest and would hide the working
    /// ones. Its reply is returned only when no other upstream answers.
    async fn race(&self, servers: &[String], request: &Message) -> Result<Message> {
        let mut error = anyhow::anyhow!("no DNS upstream");
        let mut rejected = None;
        let mut pending: futures_util::stream::FuturesUnordered<_> = servers
            .iter()
            .map(|upstream| async move {
                let result = tokio::time::timeout(
                    Duration::from_secs(5),
                    self.query_upstream(upstream, request),
                )
                .await;
                (upstream, result)
            })
            .collect();
        while let Some((upstream, result)) = futures_util::StreamExt::next(&mut pending).await {
            match result {
                Ok(Ok(response)) if answered(&response) => return Ok(response),
                Ok(Ok(response)) => {
                    tracing::debug!(
                        %upstream,
                        response_code = ?response.response_code(),
                        "DNS upstream rejected query; waiting for the others"
                    );
                    error = anyhow::anyhow!(
                        "DNS upstream {upstream} answered {}",
                        response.response_code()
                    );
                    rejected.get_or_insert(response);
                }
                Ok(Err(e)) => {
                    tracing::debug!(%upstream, error = %e, "DNS upstream failed");
                    error = e.context(format!("DNS upstream {upstream}"));
                }
                Err(_) => {
                    tracing::debug!(%upstream, "DNS upstream timed out");
                    error = anyhow::anyhow!("DNS upstream {upstream} timed out");
                }
            }
        }
        rejected.ok_or(error)
    }
    fn first_bootstrap_addr(&self, response: &Message, port: u16) -> Option<SocketAddr> {
        for r in response.answers() {
            match r.data() {
                RData::A(ip) => return Some(SocketAddr::new(IpAddr::V4(ip.0), port)),
                RData::AAAA(ip) if self.config.ipv6 => {
                    return Some(SocketAddr::new(IpAddr::V6(ip.0), port));
                }
                _ => {}
            }
        }
        None
    }
    async fn query_bootstrap_server(&self, server: &str, msg: &Message) -> Result<Message> {
        fn literal_addr(target: &Target) -> Result<SocketAddr> {
            let ip: IpAddr = target.host.parse().with_context(|| {
                format!("bootstrap server {} must use a literal IP", target.host)
            })?;
            Ok(SocketAddr::new(ip, target.port))
        }
        if server.starts_with("h3://") {
            let (target, authority, path) = parse_doh3_server(server)?;
            let addr = literal_addr(&target)?;
            return self
                .query_doh3_at(addr, &target.host, &authority, &path, msg, QUIC_DNS_TIMEOUT)
                .await;
        }
        if server.starts_with("quic://") {
            let target = parse_doq_server(server)?;
            let addr = literal_addr(&target)?;
            return self
                .query_doq_at(addr, &target.host, msg, QUIC_DNS_TIMEOUT)
                .await;
        }
        if server.starts_with("https://") {
            let (target, authority, path) = parse_doh3_server(server)?;
            let addr = literal_addr(&target)?;
            if self.config.prefer_h3 {
                match self
                    .query_doh3_at(
                        addr,
                        &target.host,
                        &authority,
                        &path,
                        msg,
                        PREFER_H3_TIMEOUT,
                    )
                    .await
                {
                    Ok(response) => return Ok(response),
                    Err(error) => {
                        tracing::debug!(
                            %server,
                            error = %error,
                            "bootstrap DoH3 failed with prefer-h3; falling back to HTTP/1.1 DoH"
                        );
                    }
                }
            }
            let uri: http::Uri = server.parse()?;
            return self
                .query_doh_at(server, &uri, &target.host, addr, msg)
                .await;
        }
        if let Some(raw) = server.strip_prefix("tls://") {
            let target = parse_server(raw, 853)?;
            let addr = literal_addr(&target)?;
            return self.query_dot_at(server, &target.host, addr, msg).await;
        }
        if let Some(raw) = server.strip_prefix("tcp://") {
            let target = parse_server(raw, 53)?;
            let addr = literal_addr(&target)?;
            return self.raw_tcp(addr, msg).await;
        }
        let raw = server.trim_start_matches("udp://");
        let target = parse_server(raw, 53)?;
        let addr = literal_addr(&target)?;
        let response = self.raw_udp(addr, msg).await?;
        if response.truncated() {
            self.raw_tcp(addr, msg).await
        } else {
            Ok(response)
        }
    }
    async fn bootstrap(&self, host: &str, port: u16) -> Result<SocketAddr> {
        if let Ok(ip) = host.parse() {
            return Ok(SocketAddr::new(ip, port));
        }
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        for kind in [RecordType::A, RecordType::AAAA] {
            if kind == RecordType::AAAA && !self.config.ipv6 {
                continue;
            }
            let mut msg = Message::new();
            msg.set_id(uuid::Uuid::new_v4().as_u128() as u16)
                .set_recursion_desired(true)
                .set_edns(make_edns0())
                .add_query(Query::query(absolute_name(&host)?, kind));
            self.apply_ecs_to(&mut msg);
            let key = cache_key(&msg)?;
            match self.cache.lock().unwrap().get(&key, msg.id()) {
                CacheLookup::Fresh(cached) | CacheLookup::Stale(cached) => {
                    if let Some(addr) = self.first_bootstrap_addr(&cached, port) {
                        return Ok(addr);
                    }
                    continue;
                }
                CacheLookup::Miss => {}
            }
            let epoch = self.cache_epoch.load(Ordering::Acquire);
            let mut negative = None;
            for server in &self.config.default_nameserver {
                let result = tokio::time::timeout(
                    Duration::from_secs(5),
                    self.query_bootstrap_server(server, &msg),
                )
                .await;
                let response = match result {
                    Ok(Ok(response)) => response,
                    Ok(Err(error)) => {
                        tracing::debug!(
                            %server,
                            error = %error,
                            "DNS bootstrap server failed; trying next"
                        );
                        continue;
                    }
                    Err(_) => {
                        tracing::debug!(%server, "DNS bootstrap server timed out; trying next");
                        continue;
                    }
                };
                if let Some(found) = self.first_bootstrap_addr(&response, port) {
                    if self.cache_epoch.load(Ordering::Acquire) == epoch {
                        let _ = Self::cache_store(&self.cache, key, &response);
                    }
                    return Ok(found);
                }
                if answered(&response) && negative.is_none() {
                    negative = Some(response);
                }
            }
            if let Some(response) = negative
                && self.cache_epoch.load(Ordering::Acquire) == epoch
            {
                let _ = Self::cache_store(&self.cache, key, &response);
            }
        }
        anyhow::bail!("DNS bootstrap failed")
    }
    async fn connect_doh_addr_with_ca(
        &self,
        server_name: &str,
        addr: SocketAddr,
        custom_ca: Option<&[u8]>,
    ) -> Result<DohConn> {
        let socket = clyntis_platform::tcp_connect(addr, &*self.hooks).await?;
        let extras = clyntis_protocol::tls::TlsExtras {
            pin_sha256: None,
            custom_ca_pem: custom_ca.map(ToOwned::to_owned),
            ech_config_list: None,
        };
        match clyntis_protocol::tls::connect_doh_transport(
            Box::new(socket),
            server_name,
            true,
            clyntis_protocol::tls::TlsFingerprint::Native,
            self.clock.clone(),
            &extras,
        )
        .await?
        {
            clyntis_protocol::tls::DohTransport::Http2(conn) => Ok(DohConn::Http2(conn)),
            clyntis_protocol::tls::DohTransport::Http1(tls) => {
                let (sender, connection) = hyper::client::conn::http1::Builder::new()
                    .max_buf_size(16384)
                    .handshake(hyper_util::rt::TokioIo::new(tls))
                    .await?;
                let driver = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(connection));
                Ok(DohConn::Http1 {
                    sender,
                    _driver: driver,
                })
            }
        }
    }
    async fn connect_doh_addr(&self, server_name: &str, addr: SocketAddr) -> Result<DohConn> {
        self.connect_doh_addr_with_ca(server_name, addr, None).await
    }
    async fn send_doh_on(
        conn: &mut DohConn,
        uri: &http::Uri,
        wire: &[u8],
        request: &Message,
    ) -> Result<(Message, bool)> {
        let path = uri
            .path_and_query()
            .map(|v| v.as_str())
            .unwrap_or("/dns-query");
        let authority = uri.authority().context("DoH authority missing")?.as_str();
        match conn {
            DohConn::Http2(h2) => {
                let body = h2.query(authority, path, wire).await?;
                let msg = Message::from_vec(&body)?;
                validate_response(request, &msg)?;
                let keep_alive = h2.is_alive();
                Ok((msg, keep_alive))
            }
            DohConn::Http1 { sender, .. } => {
                use http_body_util::{BodyExt, Full, Limited};
                sender.ready().await?;
                let outgoing = http::Request::post(path)
                    .header(http::header::HOST, authority)
                    .header(http::header::CONTENT_TYPE, "application/dns-message")
                    .header(http::header::ACCEPT, "application/dns-message")
                    .body(Full::new(bytes::Bytes::copy_from_slice(wire)))?;
                let response = sender.send_request(outgoing).await?;
                ensure!(response.status() == http::StatusCode::OK, "DoH HTTP error");
                ensure!(
                    response
                        .headers()
                        .get(http::header::CONTENT_TYPE)
                        .and_then(|v| v.to_str().ok())
                        .is_some_and(|v| v
                            .split(';')
                            .next()
                            .unwrap_or("")
                            .trim()
                            .eq_ignore_ascii_case("application/dns-message")),
                    "DoH content type mismatch"
                );
                let close = response
                    .headers()
                    .get(http::header::CONNECTION)
                    .and_then(|v| v.to_str().ok())
                    .is_some_and(|v| v.eq_ignore_ascii_case("close"));
                let body = Limited::new(response.into_body(), 65535)
                    .collect()
                    .await
                    .map_err(anyhow::Error::from_boxed)?
                    .to_bytes();
                let msg = Message::from_vec(&body)?;
                validate_response(request, &msg)?;
                let keep_alive = !close && !sender.is_closed();
                Ok((msg, keep_alive))
            }
        }
    }
    async fn query_doh_with<F, Fut>(
        pool: &ConnPool<DohConn>,
        server: &str,
        uri: &http::Uri,
        wire: &[u8],
        request: &Message,
        pooled_timeout: Duration,
        mut connect: F,
    ) -> Result<Message>
    where
        F: FnMut() -> Fut,
        Fut: std::future::Future<Output = Result<DohConn>>,
    {
        let mut pooled_attempts = 0usize;
        let mut allow_pooled = true;
        while allow_pooled && pooled_attempts < MAX_POOLED_CONNS_PER_KEY {
            match pool.pop_or_enter_handshake(server) {
                AcquireConn::Conn(mut conn) => {
                    pooled_attempts += 1;
                    match tokio::time::timeout(
                        pooled_timeout,
                        Self::send_doh_on(&mut conn, uri, wire, request),
                    )
                    .await
                    {
                        Ok(Ok((msg, keep_alive))) => {
                            if keep_alive {
                                pool.push(server, conn);
                            }
                            return Ok(msg);
                        }
                        Ok(Err(_)) => {
                            // Fast failure on a stale pooled socket; drop and try next.
                        }
                        Err(_) => {
                            // Half-open/hung pooled socket timed out; drop it and dial fresh
                            // immediately without draining other potentially dead entries.
                            allow_pooled = false;
                        }
                    }
                }
                AcquireConn::Lead(guard) => {
                    let mut conn = match connect().await {
                        Ok(conn) => conn,
                        Err(err) => {
                            guard.finish_err(&err);
                            return Err(err);
                        }
                    };
                    match Self::send_doh_on(&mut conn, uri, wire, request).await {
                        Ok((msg, keep_alive)) => {
                            if keep_alive {
                                pool.push(server, conn);
                            }
                            guard.finish_ok();
                            return Ok(msg);
                        }
                        Err(err) => {
                            guard.finish_ok();
                            return Err(err);
                        }
                    }
                }
                AcquireConn::Wait(mut rx) => loop {
                    if let Some(res) = rx.borrow_and_update().as_ref() {
                        match res {
                            Ok(()) => break,
                            Err(err) => anyhow::bail!("{err}"),
                        }
                    }
                    if rx.changed().await.is_err() {
                        break;
                    }
                },
            }
        }
        let mut conn = connect().await?;
        let (msg, keep_alive) = Self::send_doh_on(&mut conn, uri, wire, request).await?;
        if keep_alive {
            pool.push(server, conn);
        }
        Ok(msg)
    }
    #[cfg(test)]
    async fn query_doh_at_with_ca(
        &self,
        server: &str,
        uri: &http::Uri,
        server_name: &str,
        addr: SocketAddr,
        request: &Message,
        custom_ca: Option<&[u8]>,
    ) -> Result<Message> {
        // RFC 8484 §4.1: zero the DNS Message ID in DoH queries.
        let mut doh_request = request.clone();
        doh_request.set_id(0);
        let wire = doh_request.to_vec()?;
        let mut response = Self::query_doh_with(
            &self.doh_pool,
            server,
            uri,
            &wire,
            &doh_request,
            POOLED_QUERY_TIMEOUT,
            || self.connect_doh_addr_with_ca(server_name, addr, custom_ca),
        )
        .await?;
        response.set_id(request.id());
        Ok(response)
    }
    async fn query_doh_at(
        &self,
        server: &str,
        uri: &http::Uri,
        server_name: &str,
        addr: SocketAddr,
        request: &Message,
    ) -> Result<Message> {
        // RFC 8484 §4.1: zero the DNS Message ID in DoH queries.
        let mut doh_request = request.clone();
        doh_request.set_id(0);
        let wire = doh_request.to_vec()?;
        let mut response = Self::query_doh_with(
            &self.doh_pool,
            server,
            uri,
            &wire,
            &doh_request,
            POOLED_QUERY_TIMEOUT,
            || self.connect_doh_addr(server_name, addr),
        )
        .await?;
        response.set_id(request.id());
        Ok(response)
    }
    async fn query_doh(&self, server: &str, request: &Message) -> Result<Message> {
        let uri: http::Uri = server.parse()?;
        let target = Target::from_uri(&uri, 443)?;
        let addr = self.bootstrap(&target.host, target.port).await?;
        self.query_doh_at(server, &uri, &target.host, addr, request)
            .await
    }
    async fn query_doq_at(
        &self,
        addr: SocketAddr,
        server_name: &str,
        request: &Message,
        timeout: Duration,
    ) -> Result<Message> {
        // RFC 9250 §4.2.1: DNS Message ID MUST be 0 over QUIC.
        let mut doq_request = request.clone();
        doq_request.set_id(0);
        let wire = doq_request.to_vec()?;
        let raw = clyntis_protocol::quic::query_doq(
            &[addr],
            server_name,
            &wire,
            timeout,
            false,
            None,
            None,
            &*self.hooks,
            self.clock.clone(),
        )
        .await?;
        let mut response = Message::from_vec(&raw)?;
        validate_response(&doq_request, &response)?;
        response.set_id(request.id());
        Ok(response)
    }
    async fn query_doq(
        &self,
        server: &str,
        request: &Message,
        timeout: Duration,
    ) -> Result<Message> {
        let target = parse_doq_server(server)?;
        let addr = self.bootstrap(&target.host, target.port).await?;
        self.query_doq_at(addr, &target.host, request, timeout)
            .await
    }
    async fn query_doh3_at(
        &self,
        addr: SocketAddr,
        server_name: &str,
        authority: &str,
        path: &str,
        request: &Message,
        timeout: Duration,
    ) -> Result<Message> {
        // RFC 8484 §4.1: zero the DNS Message ID in DoH3 queries.
        let mut doh_request = request.clone();
        doh_request.set_id(0);
        let wire = doh_request.to_vec()?;
        let raw = clyntis_protocol::quic::query_doh3(
            &[addr],
            server_name,
            authority,
            path,
            &wire,
            timeout,
            false,
            None,
            None,
            &*self.hooks,
            self.clock.clone(),
        )
        .await?;
        let mut response = Message::from_vec(&raw)?;
        validate_response(&doh_request, &response)?;
        response.set_id(request.id());
        Ok(response)
    }
    async fn query_doh3(
        &self,
        server: &str,
        request: &Message,
        timeout: Duration,
    ) -> Result<Message> {
        let (target, authority, path) = parse_doh3_server(server)?;
        let addr = self.bootstrap(&target.host, target.port).await?;
        self.query_doh3_at(addr, &target.host, &authority, &path, request, timeout)
            .await
    }
    async fn connect_dot_addr(
        &self,
        server_name: &str,
        addr: SocketAddr,
    ) -> Result<clyntis_protocol::BoxStream> {
        let socket = clyntis_platform::tcp_connect(addr, &*self.hooks).await?;
        clyntis_protocol::tls::SecureConnector::new(self.clock.clone())
            .connect(
                Box::new(socket),
                &clyntis_protocol::tls::TlsConnectConfig {
                    server_name: server_name.to_owned(),
                    alpn: vec!["dot".into()],
                    verify_cert: true,
                    fingerprint: clyntis_protocol::tls::TlsFingerprint::Native,
                    reality: None,
                },
            )
            .await
    }
    async fn connect_dot(&self, raw: &str) -> Result<clyntis_protocol::BoxStream> {
        let target = parse_server(raw, 853)?;
        let addr = self.bootstrap(&target.host, target.port).await?;
        self.connect_dot_addr(&target.host, addr).await
    }
    async fn query_dot_at(
        &self,
        server: &str,
        server_name: &str,
        addr: SocketAddr,
        request: &Message,
    ) -> Result<Message> {
        Self::query_dot_with(
            &self.dot_pool,
            server,
            request,
            POOLED_QUERY_TIMEOUT,
            || self.connect_dot_addr(server_name, addr),
        )
        .await
    }
    async fn query_dot_with<F, Fut>(
        pool: &ConnPool<clyntis_protocol::BoxStream>,
        server: &str,
        request: &Message,
        pooled_timeout: Duration,
        mut connect: F,
    ) -> Result<Message>
    where
        F: FnMut() -> Fut,
        Fut: std::future::Future<Output = Result<clyntis_protocol::BoxStream>>,
    {
        let mut pooled_attempts = 0usize;
        let mut allow_pooled = true;
        while allow_pooled && pooled_attempts < MAX_POOLED_CONNS_PER_KEY {
            match pool.pop_or_enter_handshake(server) {
                AcquireConn::Conn(mut stream) => {
                    pooled_attempts += 1;
                    match tokio::time::timeout(
                        pooled_timeout,
                        Self::exchange_stream_ref(&mut stream, request),
                    )
                    .await
                    {
                        Ok(Ok(response)) => {
                            pool.push(server, stream);
                            return Ok(response);
                        }
                        Ok(Err(_)) => {
                            // Fast failure on a stale pooled socket; drop and try next.
                        }
                        Err(_) => {
                            // Half-open/hung pooled socket timed out; drop it and dial fresh
                            // immediately without draining other potentially dead entries.
                            allow_pooled = false;
                        }
                    }
                }
                AcquireConn::Lead(guard) => {
                    let mut stream = match connect().await {
                        Ok(stream) => stream,
                        Err(err) => {
                            guard.finish_err(&err);
                            return Err(err);
                        }
                    };
                    match Self::exchange_stream_ref(&mut stream, request).await {
                        Ok(response) => {
                            pool.push(server, stream);
                            guard.finish_ok();
                            return Ok(response);
                        }
                        Err(err) => {
                            guard.finish_ok();
                            return Err(err);
                        }
                    }
                }
                AcquireConn::Wait(mut rx) => loop {
                    if let Some(res) = rx.borrow_and_update().as_ref() {
                        match res {
                            Ok(()) => break,
                            Err(err) => anyhow::bail!("{err}"),
                        }
                    }
                    if rx.changed().await.is_err() {
                        break;
                    }
                },
            }
        }
        let mut stream = connect().await?;
        let response = Self::exchange_stream_ref(&mut stream, request).await?;
        pool.push(server, stream);
        Ok(response)
    }
    async fn query_dot(&self, server: &str, raw: &str, request: &Message) -> Result<Message> {
        Self::query_dot_with(
            &self.dot_pool,
            server,
            request,
            POOLED_QUERY_TIMEOUT,
            || self.connect_dot(raw),
        )
        .await
    }
    async fn query_upstream(&self, server: &str, request: &Message) -> Result<Message> {
        if server.starts_with("h3://") {
            return self.query_doh3(server, request, QUIC_DNS_TIMEOUT).await;
        }
        if server.starts_with("quic://") {
            return self.query_doq(server, request, QUIC_DNS_TIMEOUT).await;
        }
        if server.starts_with("https://") {
            if self.config.prefer_h3 {
                match self.query_doh3(server, request, PREFER_H3_TIMEOUT).await {
                    Ok(response) => return Ok(response),
                    Err(error) => {
                        tracing::debug!(
                            %server,
                            error = %error,
                            "DoH3 failed with prefer-h3; falling back to HTTP/1.1 DoH"
                        );
                    }
                }
            }
            return self.query_doh(server, request).await;
        }
        if let Some(raw) = server.strip_prefix("tls://") {
            return self.query_dot(server, raw, request).await;
        }
        let tcp = server.starts_with("tcp://");
        let raw = server
            .trim_start_matches("udp://")
            .trim_start_matches("tcp://");
        let target = parse_server(raw, 53)?;
        let addr = self.bootstrap(&target.host, target.port).await?;
        if tcp {
            self.raw_tcp(addr, request).await
        } else {
            let response = self.raw_udp(addr, request).await?;
            if response.truncated() {
                self.raw_tcp(addr, request).await
            } else {
                Ok(response)
            }
        }
    }
    async fn raw_udp(&self, addr: SocketAddr, request: &Message) -> Result<Message> {
        let bind = if addr.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        }
        .parse()?;
        let socket = clyntis_platform::udp_bind_for(bind, Some(addr), &*self.hooks)?;
        socket.connect(addr).await?;
        let query = request.to_vec()?;
        // A lost datagram is common on mobile networks: resend after 1 s and
        // 2 s instead of waiting out the whole 3 s on one packet.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        loop {
            socket.send(&query).await?;
            let resend = (tokio::time::Instant::now() + Duration::from_secs(1)).min(deadline);
            loop {
                match tokio::time::timeout_at(resend, socket.readable()).await {
                    Ok(Ok(())) => match try_recv_dns_message(&socket, request) {
                        Ok(Ok(response)) => return Ok(response),
                        Ok(Err(mismatch)) => {
                            // RFC 5452 §9.2: ignore spoofed/mismatched UDP
                            // packets and keep waiting for the genuine reply.
                            tracing::debug!(%addr, error = %mismatch, "ignoring mismatched UDP DNS packet");
                            continue;
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
                        Err(e) => return Err(e.into()),
                    },
                    Ok(Err(e)) => return Err(e.into()),
                    Err(_) if resend < deadline => break,
                    Err(elapsed) => return Err(elapsed.into()),
                }
            }
        }
    }
    async fn raw_tcp(&self, addr: SocketAddr, request: &Message) -> Result<Message> {
        let socket = clyntis_platform::tcp_connect(addr, &*self.hooks).await?;
        Self::exchange_stream(socket, request).await
    }
    async fn exchange_stream<S>(mut socket: S, request: &Message) -> Result<Message>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    {
        Self::exchange_stream_ref(&mut socket, request).await
    }
    async fn exchange_stream_ref<S>(socket: &mut S, request: &Message) -> Result<Message>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + ?Sized,
    {
        let bytes = request.to_vec()?;
        let len = u16::try_from(bytes.len()).context("DNS TCP request too large")?;
        socket.write_u16(len).await?;
        socket.write_all(&bytes).await?;
        let n = socket.read_u16().await?;
        let mut bytes = vec![0; n as usize];
        socket.read_exact(&mut bytes).await?;
        let response = Message::from_vec(&bytes)?;
        validate_response(request, &response)?;
        Ok(response)
    }
    fn is_fake_ip_excluded(&self, host: &str) -> bool {
        let matched = self
            .policy
            .read()
            .unwrap()
            .filters
            .iter()
            .any(|m| m.evaluate(host, None, 0, "", false) == Some(true));
        match self.config.fake_ip_filter_mode {
            clyntis_config::FakeIpFilterMode::Blacklist => matched,
            clyntis_config::FakeIpFilterMode::Whitelist => !matched,
        }
    }
    pub async fn answer(&self, bytes: &[u8]) -> Result<Vec<u8>> {
        let request = Message::from_vec(bytes)?;
        ensure!(
            request.message_type() == MessageType::Query
                && request.op_code() == OpCode::Query
                && request.queries().len() == 1,
            "unsupported DNS request"
        );
        let query = &request.queries()[0];
        let host = query
            .name()
            .to_ascii()
            .trim_end_matches('.')
            .to_ascii_lowercase();
        // Ad blocking answers first: the app fails at once instead of connecting.
        if let Some(filter) = self.adblock()
            && let Some(block) = filter.refuses_name(&host)
        {
            self.adblock_stats.record(&host, "dns");
            tracing::debug!(
                host,
                matched = block.matched(),
                "[DNS] ad block refused query"
            );
            let mut response = Message::new();
            response
                .set_id(request.id())
                .set_message_type(MessageType::Response)
                .set_recursion_desired(request.recursion_desired())
                .set_recursion_available(true)
                .add_query(query.clone());
            // `null` answers an unroutable address (other types get no data):
            // some apps retry an NXDOMAIN at once, but give up on 0.0.0.0.
            if !filter.null_answer {
                response.set_response_code(ResponseCode::NXDomain);
            } else if let Some(data) = match query.query_type() {
                RecordType::A => Some(RData::A(A(std::net::Ipv4Addr::UNSPECIFIED))),
                RecordType::AAAA => Some(RData::AAAA(AAAA(std::net::Ipv6Addr::UNSPECIFIED))),
                _ => None,
            } {
                response.add_answer(Record::from_rdata(query.name().clone(), 300, data));
            }
            echo_edns(&request, &mut response);
            return Ok(response.to_vec()?);
        }
        let mut response = Message::new();
        response
            .set_id(request.id())
            .set_message_type(MessageType::Response)
            .set_recursion_desired(request.recursion_desired())
            .set_recursion_available(true)
            .add_query(query.clone());
        if query.query_class() == DNSClass::IN
            && query.query_type() == RecordType::AAAA
            && !self.config.ipv6
        {
            echo_edns(&request, &mut response);
            return Ok(response.to_vec()?);
        }
        if self.host_values(&host).is_some()
            && query.query_class() == DNSClass::IN
            && matches!(query.query_type(), RecordType::HTTPS | RecordType::SVCB)
        {
            echo_edns(&request, &mut response);
            return Ok(response.to_vec()?);
        }
        if self.host_values(&host).is_some()
            && matches!(query.query_type(), RecordType::A | RecordType::AAAA)
        {
            match self.lookup_inner(&host, 0, LookupScope::Default).await {
                Ok(addresses) => {
                    for addr in addresses {
                        let data = match addr.ip() {
                            IpAddr::V4(ip) if query.query_type() == RecordType::A => {
                                Some(RData::A(A(ip)))
                            }
                            IpAddr::V6(ip) if query.query_type() == RecordType::AAAA => {
                                Some(RData::AAAA(AAAA(ip)))
                            }
                            _ => None,
                        };
                        if let Some(data) = data {
                            response.add_answer(Record::from_rdata(query.name().clone(), 60, data));
                        }
                    }
                }
                Err(_) => {
                    response.set_response_code(ResponseCode::ServFail);
                }
            }
            echo_edns(&request, &mut response);
            return Ok(response.to_vec()?);
        }
        if self.config.enhanced_mode == "fake-ip"
            && query.query_class() == DNSClass::IN
            && query.query_type() == RecordType::PTR
            && let Some(ip) = parse_reverse_ptr(&host)
            && self.is_fake_ip(ip)
        {
            if let Some(domain) = self.original(ip) {
                match absolute_name(&domain) {
                    Ok(target) => {
                        response.add_answer(Record::from_rdata(
                            query.name().clone(),
                            60,
                            RData::PTR(PTR(target)),
                        ));
                    }
                    Err(_) => {
                        response.set_response_code(ResponseCode::ServFail);
                    }
                }
            } else {
                response.set_response_code(ResponseCode::NXDomain);
            }
            echo_edns(&request, &mut response);
            return Ok(response.to_vec()?);
        }
        if self.config.enhanced_mode == "fake-ip"
            && query.query_class() == DNSClass::IN
            && !self.is_fake_ip_excluded(&host)
        {
            // Return NODATA for HTTPS/SVCB in fake-ip mode so clients do not
            // receive upstream ipv4hint/ipv6hint (which may be poisoned and
            // bypass Fake-IP) or CNAME chains that break domain-based routing.
            if matches!(query.query_type(), RecordType::HTTPS | RecordType::SVCB) {
                echo_edns(&request, &mut response);
                return Ok(response.to_vec()?);
            }
            if matches!(query.query_type(), RecordType::A | RecordType::AAAA) {
                if absolute_name(&host).is_err() {
                    response.set_response_code(ResponseCode::FormErr);
                    echo_edns(&request, &mut response);
                    return Ok(response.to_vec()?);
                }
                let ip = match self.fake_address(&host, query.query_type() == RecordType::AAAA) {
                    Ok(ip) => ip,
                    Err(_) => {
                        response.set_response_code(ResponseCode::ServFail);
                        echo_edns(&request, &mut response);
                        return Ok(response.to_vec()?);
                    }
                };
                let data = match ip {
                    IpAddr::V4(ip) => RData::A(A(ip)),
                    IpAddr::V6(ip) => RData::AAAA(AAAA(ip)),
                };
                response.add_answer(Record::from_rdata(query.name().clone(), 60, data));
                echo_edns(&request, &mut response);
                return Ok(response.to_vec()?);
            }
        }
        match self.cached_exchange(&request).await {
            Ok(upstream) => {
                response = upstream;
            }
            Err(_) => {
                response.set_response_code(ResponseCode::ServFail);
            }
        }
        echo_edns(&request, &mut response);
        Ok(response.to_vec()?)
    }
    pub(crate) fn fake_address(&self, host: &str, v6: bool) -> Result<IpAddr> {
        absolute_name(host).context("unsupported fake-IP hostname")?;
        let mut map = self.fake.lock().unwrap();
        if let Some(ip) = map.get(host, v6) {
            return Ok(ip);
        }
        if map.len() >= map.capacity {
            map.evict();
        }
        let ip = map.allocate(self.config.fake_ip_range, self.config.fake_ip_range6, v6)?;
        map.insert(Arc::<str>::from(host), ip);
        Ok(ip)
    }
}
/// Non-async UDP receive helper keeping the 4 KiB scratch buffer off the
/// `raw_udp` async future state machine and off the heap.
fn try_recv_dns_message(
    socket: &tokio::net::UdpSocket,
    request: &Message,
) -> std::io::Result<Result<Message>> {
    let mut scratch = [std::mem::MaybeUninit::uninit(); 4096];
    let mut buf = tokio::io::ReadBuf::uninit(&mut scratch);
    socket.try_recv_buf(&mut buf)?;
    Ok((|| {
        let response = Message::from_vec(buf.filled())?;
        validate_response(request, &response)?;
        Ok(response)
    })())
}
fn parse_server(server: &str, default: u16) -> Result<Target> {
    if let Some(inner) = server.strip_prefix('[').and_then(|s| s.strip_suffix(']'))
        && let Ok(ip) = inner.parse::<IpAddr>()
    {
        return Target::new(ip.to_string(), default);
    }
    if let Ok(ip) = server.parse::<IpAddr>() {
        Target::new(ip.to_string(), default)
    } else if let Ok(target) = Target::parse(server) {
        Ok(target)
    } else {
        Target::new(server, default)
    }
}
fn parse_doq_server(server: &str) -> Result<Target> {
    let raw = server
        .strip_prefix("quic://")
        .context("expected quic:// DNS upstream")?
        .trim_end_matches('/');
    ensure!(!raw.is_empty(), "empty quic:// DNS upstream");
    parse_server(raw, 853)
}
fn parse_doh3_server(server: &str) -> Result<(Target, String, String)> {
    ensure!(
        server.starts_with("h3://") || server.starts_with("https://"),
        "expected h3:// or https:// DNS upstream"
    );
    let uri: http::Uri = server.parse()?;
    let target = Target::from_uri(&uri, 443)?;
    let authority = uri
        .authority()
        .context("DoH3 authority missing")?
        .as_str()
        .to_owned();
    let path = uri
        .path_and_query()
        .map(|v| v.as_str())
        .filter(|v| !v.is_empty() && *v != "/")
        .unwrap_or("/dns-query")
        .to_owned();
    Ok((target, authority, path))
}
fn parse_reverse_ptr(host: &str) -> Option<IpAddr> {
    if let Some(prefix) = host.strip_suffix(".in-addr.arpa") {
        let mut parts = prefix.split('.');
        let d = parts.next()?;
        let c = parts.next()?;
        let b = parts.next()?;
        let a = parts.next()?;
        if parts.next().is_some() {
            return None;
        }
        let parse_octet = |s: &str| -> Option<u8> {
            (!s.is_empty() && s.bytes().all(|ch| ch.is_ascii_digit()))
                .then(|| s.parse::<u8>().ok())
                .flatten()
        };
        return Some(IpAddr::V4(std::net::Ipv4Addr::new(
            parse_octet(a)?,
            parse_octet(b)?,
            parse_octet(c)?,
            parse_octet(d)?,
        )));
    }
    if let Some(prefix) = host.strip_suffix(".ip6.arpa") {
        let mut bits = 0u128;
        let mut count = 0usize;
        for label in prefix.split('.') {
            if count >= 32 || label.len() != 1 {
                return None;
            }
            let nibble = (label.as_bytes()[0] as char).to_digit(16)? as u128;
            bits |= nibble << (count * 4);
            count += 1;
        }
        if count != 32 {
            return None;
        }
        return Some(IpAddr::V6(std::net::Ipv6Addr::from(bits)));
    }
    None
}

fn absolute_name(host: &str) -> Result<Name> {
    let mut name = Name::from_ascii(host)?;
    // Wire names are always absolute; keep the original question equivalent
    // to its decoded response even when configuration omits the final dot.
    name.set_fqdn(true);
    Ok(name)
}

fn validate_response(request: &Message, response: &Message) -> Result<()> {
    ensure!(
        response.id() == request.id()
            && response.message_type() == MessageType::Response
            && response.op_code() == request.op_code()
            && response.queries() == request.queries(),
        "DNS response mismatch"
    );
    Ok(())
}

#[cfg(test)]
mod perf_tests {
    use super::*;
    use hickory_proto::rr::rdata::SOA;
    use std::sync::atomic::AtomicUsize;

    fn make_query(name: &str, id: u16, kind: RecordType) -> Message {
        let mut msg = Message::new();
        msg.set_id(id)
            .set_recursion_desired(true)
            .add_query(Query::query(Name::from_ascii(name).unwrap(), kind));
        msg
    }

    #[tokio::test]
    async fn singleflight_coalesces_concurrent_misses_and_recovers_on_cancel() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let address = udp.local_addr().unwrap().to_string();
            let hits = Arc::new(AtomicUsize::new(0));
            let hits_server = hits.clone();
            let _server = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(async move {
                let udp = Arc::new(udp);
                let mut buf = [0u8; 4096];
                loop {
                    let (n, peer) = udp.recv_from(&mut buf).await.unwrap();
                    let mut reply = Message::from_vec(&buf[..n]).unwrap();
                    hits_server.fetch_add(1, Ordering::SeqCst);
                    let qname = reply.queries()[0].name().clone();
                    reply
                        .set_message_type(MessageType::Response)
                        .set_recursion_available(true);
                    reply.add_answer(Record::from_rdata(
                        qname,
                        60,
                        RData::A(A("192.0.2.55".parse().unwrap())),
                    ));
                    let udp = udp.clone();
                    tokio::spawn(async move {
                        tokio::time::sleep(Duration::from_millis(80)).await;
                        let _ = udp.send_to(&reply.to_vec().unwrap(), peer).await;
                    });
                }
            }));
            let resolver = Arc::new(Resolver::new(
                Dns {
                    nameserver: vec![address],
                    enhanced_mode: "redir-host".into(),
                    ipv6: false,
                    ..Dns::default()
                },
                Arc::new(clyntis_platform::DefaultHooks),
            ));

            // 4 concurrent misses with different IDs coalesce into 1 upstream query.
            let mut tasks = Vec::new();
            for id in 10..14u16 {
                let r = resolver.clone();
                tasks.push(tokio::spawn(async move {
                    let req = make_query("coalesce.test", id, RecordType::A)
                        .to_vec()
                        .unwrap();
                    let raw = r.answer(&req).await.unwrap();
                    (id, Message::from_vec(&raw).unwrap())
                }));
            }
            for task in tasks {
                let (expected_id, reply) = task.await.unwrap();
                assert_eq!(reply.id(), expected_id);
                assert_eq!(
                    reply.answers()[0].data(),
                    &RData::A(A("192.0.2.55".parse().unwrap()))
                );
            }
            assert_eq!(hits.load(Ordering::SeqCst), 1);
            assert!(resolver.inflight.lock().unwrap().is_empty());

            // Leader cancellation frees the inflight slot so follower retries and succeeds.
            let leader = {
                let r = resolver.clone();
                tokio::spawn(async move {
                    let req = make_query("cancel.test", 20, RecordType::A)
                        .to_vec()
                        .unwrap();
                    r.answer(&req).await
                })
            };
            tokio::time::sleep(Duration::from_millis(15)).await;
            let follower = {
                let r = resolver.clone();
                tokio::spawn(async move {
                    let req = make_query("cancel.test", 21, RecordType::A)
                        .to_vec()
                        .unwrap();
                    r.answer(&req).await
                })
            };
            tokio::time::sleep(Duration::from_millis(15)).await;
            leader.abort();
            let reply = Message::from_vec(&follower.await.unwrap().unwrap()).unwrap();
            assert_eq!(reply.id(), 21);
            assert_eq!(
                reply.answers()[0].data(),
                &RData::A(A("192.0.2.55".parse().unwrap()))
            );
            assert!(resolver.inflight.lock().unwrap().is_empty());
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn nodata_without_soa_caches_with_fallback_ttl() {
        let mut nodata = Message::new();
        nodata
            .set_message_type(MessageType::Response)
            .set_response_code(ResponseCode::NoError);
        assert_eq!(cache_ttl(&nodata), NEGATIVE_FALLBACK_TTL);

        let mut nodata_zero_soa = nodata.clone();
        nodata_zero_soa.add_name_server(Record::from_rdata(
            Name::from_ascii("test.").unwrap(),
            60,
            RData::SOA(SOA::new(
                Name::from_ascii("ns.test.").unwrap(),
                Name::from_ascii("host.test.").unwrap(),
                1,
                60,
                60,
                60,
                0,
            )),
        ));
        assert_eq!(cache_ttl(&nodata_zero_soa), 0);

        let mut servfail = Message::new();
        servfail
            .set_message_type(MessageType::Response)
            .set_response_code(ResponseCode::ServFail);
        assert_eq!(cache_ttl(&servfail), 0);

        // End-to-end: second lookup of an IPv4-only host hits cached NODATA AAAA.
        tokio::time::timeout(Duration::from_secs(5), async {
            let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let address = udp.local_addr().unwrap().to_string();
            let aaaa_hits = Arc::new(AtomicUsize::new(0));
            let aaaa_server = aaaa_hits.clone();
            let _server = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                loop {
                    let (n, peer) = udp.recv_from(&mut buf).await.unwrap();
                    let mut reply = Message::from_vec(&buf[..n]).unwrap();
                    let query = reply.queries()[0].clone();
                    reply
                        .set_message_type(MessageType::Response)
                        .set_response_code(ResponseCode::NoError);
                    if query.query_type() == RecordType::A {
                        reply.add_answer(Record::from_rdata(
                            query.name().clone(),
                            60,
                            RData::A(A("192.0.2.77".parse().unwrap())),
                        ));
                    } else if query.query_type() == RecordType::AAAA {
                        aaaa_server.fetch_add(1, Ordering::SeqCst);
                        // Empty answers, no authority SOA (NODATA).
                    }
                    udp.send_to(&reply.to_vec().unwrap(), peer).await.unwrap();
                }
            }));
            let resolver = Resolver::new(
                Dns {
                    nameserver: vec![address],
                    ipv6: true,
                    ..Dns::default()
                },
                Arc::new(clyntis_platform::DefaultHooks),
            );
            for _ in 0..2 {
                assert_eq!(
                    resolver.lookup("v4only.test", 443).await.unwrap(),
                    vec!["192.0.2.77:443".parse::<SocketAddr>().unwrap()]
                );
            }
            assert_eq!(aaaa_hits.load(Ordering::SeqCst), 1);
        })
        .await
        .unwrap();
    }

    #[test]
    fn cache_tracks_total_bytes_incrementally() {
        let sum = |cache: &Cache| -> usize { cache.entries.values().map(|e| e.size).sum() };
        let mut cache = Cache::default();
        assert_eq!(cache.total_bytes, 0);

        // Insert and overwrite with different payload sizes.
        cache.insert(b"k1".to_vec(), vec![1u8; 100], 60, true);
        assert_eq!(cache.total_bytes, sum(&cache));
        cache.insert(b"k1".to_vec(), vec![2u8; 250], 60, true);
        assert_eq!(cache.total_bytes, sum(&cache));
        cache.insert(b"k2".to_vec(), vec![3u8; 150], 60, true);
        assert_eq!(cache.total_bytes, sum(&cache));

        // Lazy expiry on get decrements total_bytes once past optimistic window.
        let past = Instant::now() - Duration::from_secs(1);
        let entry = cache.entries.get_mut(b"k2".as_slice()).unwrap();
        entry.expires = past;
        entry.stale_expires = past;
        assert!(matches!(cache.get(b"k2", 1), CacheLookup::Miss));
        assert!(!cache.entries.contains_key(b"k2".as_slice()));
        assert_eq!(cache.total_bytes, sum(&cache));

        // Prune expired and byte-limit eviction maintain exact total_bytes.
        let big = vec![0u8; 64 * 1024];
        for i in 0..24u32 {
            cache.insert(format!("big-{i}").into_bytes(), big.clone(), 60, true);
            assert!(cache.total_bytes <= CACHE_BYTES);
            assert_eq!(cache.total_bytes, sum(&cache));
        }
        for entry in cache.entries.values_mut() {
            entry.expires = past;
            entry.stale_expires = past;
        }
        cache.prune_expired(Instant::now());
        assert_eq!(cache.entries.len(), 0);
        assert_eq!(cache.total_bytes, 0);
    }

    #[tokio::test]
    async fn lookup_proxy_and_bootstrap_use_caches() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let address = udp.local_addr().unwrap().to_string();
            let hits = Arc::new(AtomicUsize::new(0));
            let hits_server = hits.clone();
            let _server = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                loop {
                    let (n, peer) = udp.recv_from(&mut buf).await.unwrap();
                    let mut reply = Message::from_vec(&buf[..n]).unwrap();
                    hits_server.fetch_add(1, Ordering::SeqCst);
                    let qname = reply.queries()[0].name().clone();
                    reply.set_message_type(MessageType::Response);
                    reply.add_answer(Record::from_rdata(
                        qname,
                        60,
                        RData::A(A("192.0.2.88".parse().unwrap())),
                    ));
                    udp.send_to(&reply.to_vec().unwrap(), peer).await.unwrap();
                }
            }));
            let resolver = Resolver::new(
                Dns {
                    nameserver: vec!["127.0.0.1:1".into()],
                    proxy_server_nameserver: vec![address.clone()],
                    default_nameserver: vec![address],
                    ipv6: false,
                    ..Dns::default()
                },
                Arc::new(clyntis_platform::DefaultHooks),
            );
            for _ in 0..2 {
                assert_eq!(
                    resolver.lookup_proxy("node.proxy.test", 443).await.unwrap(),
                    vec!["192.0.2.88:443".parse::<SocketAddr>().unwrap()]
                );
            }
            assert_eq!(hits.load(Ordering::SeqCst), 1);
            assert_eq!(resolver.cache.lock().unwrap().entries.len(), 0);
            assert_eq!(resolver.proxy_cache.lock().unwrap().entries.len(), 1);

            for _ in 0..2 {
                assert_eq!(
                    resolver.bootstrap("doh.bootstrap.test", 443).await.unwrap(),
                    "192.0.2.88:443".parse::<SocketAddr>().unwrap()
                );
            }
            assert_eq!(hits.load(Ordering::SeqCst), 2);
            assert_eq!(resolver.cache.lock().unwrap().entries.len(), 1);

            resolver.clear_cache();
            assert_eq!(resolver.cache.lock().unwrap().entries.len(), 0);
            assert_eq!(resolver.proxy_cache.lock().unwrap().entries.len(), 0);
        })
        .await
        .unwrap();
    }

    #[test]
    fn wildcard_hosts_fake_map_arc_and_original_fast_path() {
        let config = Dns {
            enhanced_mode: "redir-host".into(),
            ..Default::default()
        };
        let redir = Resolver::new(config, Arc::new(clyntis_platform::DefaultHooks));
        let ip = redir.fake_address("shared.test", false).unwrap();
        // Fast path skips fake map when enhanced_mode != "fake-ip".
        assert_eq!(redir.original(ip), None);

        let resolver = Resolver::new(Dns::default(), Arc::new(clyntis_platform::DefaultHooks));
        let fake_ip = resolver.fake_address("shared.test", false).unwrap();
        assert_eq!(
            resolver.fake_address("shared.test", false).unwrap(),
            fake_ip
        );
        assert_eq!(resolver.original(fake_ip).as_deref(), Some("shared.test"));
        assert_eq!(resolver.original("1.1.1.1".parse().unwrap()), None);
        {
            let map = resolver.fake.lock().unwrap();
            let (name_key, _) = map.by_name[0].get_key_value("shared.test").unwrap();
            let ip_val = map.by_ip.get(&fake_ip).unwrap();
            assert!(Arc::ptr_eq(name_key, ip_val));
        }

        let mut hosts = std::collections::BTreeMap::new();
        hosts.insert(
            "+.example.test".into(),
            clyntis_config::Strings::One("192.0.2.1".into()),
        );
        hosts.insert(
            "+.sub.example.test".into(),
            clyntis_config::Strings::One("192.0.2.2".into()),
        );
        hosts.insert(
            "exact.sub.example.test".into(),
            clyntis_config::Strings::One("192.0.2.3".into()),
        );
        resolver
            .configure(&hosts, None, &crate::resources::Resources::default())
            .unwrap();
        assert_eq!(
            resolver.host_values("a.example.test"),
            Some(vec!["192.0.2.1".into()])
        );
        assert_eq!(
            resolver.host_values("a.sub.example.test"),
            Some(vec!["192.0.2.2".into()])
        );
        assert_eq!(
            resolver.host_values("exact.sub.example.test"),
            Some(vec!["192.0.2.3".into()])
        );
        assert!(resolver.is_fake_ip_excluded("localhost"));
        assert!(resolver.is_fake_ip_excluded("printer.local"));
        assert!(!resolver.is_fake_ip_excluded("example.com"));
    }

    #[test]
    fn hosted_proxy_cache_cap_and_cache_key() {
        let resolver = Resolver::new(Dns::default(), Arc::new(clyntis_platform::DefaultHooks));
        resolver.set_fake_capacity(8192);
        assert_eq!(
            resolver.proxy_cache.lock().unwrap().max_bytes,
            HOSTED_PROXY_CACHE_BYTES
        );
        resolver.clear_cache();
        assert_eq!(
            resolver.proxy_cache.lock().unwrap().max_bytes,
            HOSTED_PROXY_CACHE_BYTES
        );

        let mut msg_a = Message::new();
        msg_a.set_id(1);
        msg_a.add_query(Query::query(
            Name::from_ascii("Example.COM.").unwrap(),
            RecordType::A,
        ));
        let mut msg_b = Message::new();
        msg_b.set_id(999);
        msg_b.add_query(Query::query(
            Name::from_ascii("example.com.").unwrap(),
            RecordType::A,
        ));
        assert_eq!(cache_key(&msg_a).unwrap(), cache_key(&msg_b).unwrap());

        let mut msg_aaaa = msg_b.clone();
        msg_aaaa.queries_mut()[0].set_query_type(RecordType::AAAA);
        assert_ne!(cache_key(&msg_a).unwrap(), cache_key(&msg_aaaa).unwrap());
    }

    #[tokio::test]
    async fn optimistic_cache_returns_stale_and_triggers_singleflight_refresh() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let address = udp.local_addr().unwrap().to_string();
            let hits = Arc::new(AtomicUsize::new(0));
            let hits_server = hits.clone();
            let _server = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                loop {
                    let (n, peer) = udp.recv_from(&mut buf).await.unwrap();
                    let mut reply = Message::from_vec(&buf[..n]).unwrap();
                    let count = hits_server.fetch_add(1, Ordering::SeqCst) + 1;
                    let qname = reply.queries()[0].name().clone();
                    reply
                        .set_message_type(MessageType::Response)
                        .set_recursion_available(true);
                    let ip = if count == 1 { "192.0.2.1" } else { "192.0.2.2" };
                    reply.add_answer(Record::from_rdata(
                        qname,
                        60,
                        RData::A(A(ip.parse().unwrap())),
                    ));
                    udp.send_to(&reply.to_vec().unwrap(), peer).await.unwrap();
                }
            }));
            let resolver = Resolver::new(
                Dns {
                    nameserver: vec![address],
                    enhanced_mode: "redir-host".into(),
                    ipv6: false,
                    ..Dns::default()
                },
                Arc::new(clyntis_platform::DefaultHooks),
            );

            // First query populates cache with 192.0.2.1.
            assert_eq!(
                resolver.lookup("opt.test", 443).await.unwrap(),
                vec!["192.0.2.1:443".parse::<SocketAddr>().unwrap()]
            );
            assert_eq!(hits.load(Ordering::SeqCst), 1);

            // Expire the entry's fresh TTL while keeping it in the optimistic window.
            {
                let mut cache = resolver.cache.lock().unwrap();
                for entry in cache.entries.values_mut() {
                    entry.expires = Instant::now() - Duration::from_secs(1);
                    entry.stale_expires = Instant::now() + Duration::from_secs(60);
                }
            }

            // Concurrent stale hits return stale 192.0.2.1 immediately and coalesce
            // the background refresh into a single upstream query.
            let (r1, r2) = tokio::join!(
                resolver.lookup("opt.test", 443),
                resolver.lookup("opt.test", 443)
            );
            assert_eq!(
                r1.unwrap(),
                vec!["192.0.2.1:443".parse::<SocketAddr>().unwrap()]
            );
            assert_eq!(
                r2.unwrap(),
                vec!["192.0.2.1:443".parse::<SocketAddr>().unwrap()]
            );

            // Wait for background refresh to store 192.0.2.2.
            for _ in 0..40 {
                if hits.load(Ordering::SeqCst) >= 2 && resolver.inflight.lock().unwrap().is_empty()
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            assert_eq!(hits.load(Ordering::SeqCst), 2);
            assert_eq!(
                resolver.lookup("opt.test", 443).await.unwrap(),
                vec!["192.0.2.2:443".parse::<SocketAddr>().unwrap()]
            );
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn rdrc_negative_caching_caches_servfail_and_refused() {
        tokio::time::timeout(Duration::from_secs(5), async {
            for code in [ResponseCode::ServFail, ResponseCode::Refused] {
                let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
                let address = udp.local_addr().unwrap().to_string();
                let hits = Arc::new(AtomicUsize::new(0));
                let hits_server = hits.clone();
                let _server = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    loop {
                        let (n, peer) = udp.recv_from(&mut buf).await.unwrap();
                        let mut reply = Message::from_vec(&buf[..n]).unwrap();
                        hits_server.fetch_add(1, Ordering::SeqCst);
                        reply
                            .set_message_type(MessageType::Response)
                            .set_response_code(code);
                        udp.send_to(&reply.to_vec().unwrap(), peer).await.unwrap();
                    }
                }));
                let resolver = Resolver::new(
                    Dns {
                        nameserver: vec![address],
                        enhanced_mode: "redir-host".into(),
                        ipv6: false,
                        ..Dns::default()
                    },
                    Arc::new(clyntis_platform::DefaultHooks),
                );
                let req1 = make_query("fail.test", 1, RecordType::A).to_vec().unwrap();
                let req2 = make_query("fail.test", 2, RecordType::A).to_vec().unwrap();
                let res1 = Message::from_vec(&resolver.answer(&req1).await.unwrap()).unwrap();
                let res2 = Message::from_vec(&resolver.answer(&req2).await.unwrap()).unwrap();
                assert_eq!(res1.response_code(), code);
                assert_eq!(res2.response_code(), code);
                assert_eq!(hits.load(Ordering::SeqCst), 1);

                // Negative RDRC entries do NOT serve optimistically past expiry.
                {
                    let mut cache = resolver.cache.lock().unwrap();
                    for entry in cache.entries.values_mut() {
                        assert_eq!(entry.expires, entry.stale_expires);
                        let past = Instant::now() - Duration::from_secs(1);
                        entry.expires = past;
                        entry.stale_expires = past;
                    }
                }
                let req3 = make_query("fail.test", 3, RecordType::A).to_vec().unwrap();
                let res3 = Message::from_vec(&resolver.answer(&req3).await.unwrap()).unwrap();
                assert_eq!(res3.response_code(), code);
                assert_eq!(hits.load(Ordering::SeqCst), 2);
            }
        })
        .await
        .unwrap();
    }

    #[test]
    fn resolver_set_max_bytes_shrinks_cache_cleanly() {
        let resolver = Resolver::new(Dns::default(), Arc::new(clyntis_platform::DefaultHooks));
        {
            let mut cache = resolver.cache.lock().unwrap();
            for i in 0..10u32 {
                cache.insert(format!("key-{i}").into_bytes(), vec![1u8; 512], 60, true);
            }
        }
        let initial_count = resolver.cache_entry_count();
        assert_eq!(initial_count, 10);
        // Each entry is ~512 + 5 + 256 = 773 bytes; cap at 2500 bytes keeps ~3 entries.
        resolver.set_max_bytes(2500);
        let cache = resolver.cache.lock().unwrap();
        assert!(cache.total_bytes <= 2500);
        assert!(!cache.entries.is_empty() && cache.entries.len() < initial_count);
    }

    #[test]
    fn resolver_shrink_to_bytes_preserves_ceiling() {
        let resolver = Resolver::new(Dns::default(), Arc::new(clyntis_platform::DefaultHooks));
        {
            let mut cache = resolver.cache.lock().unwrap();
            let mut proxy_cache = resolver.proxy_cache.lock().unwrap();
            for i in 0..40u32 {
                cache.insert(
                    format!("cache-{i}").into_bytes(),
                    vec![1u8; 8 * 1024],
                    60,
                    true,
                );
                proxy_cache.insert(
                    format!("proxy-{i}").into_bytes(),
                    vec![2u8; 8 * 1024],
                    60,
                    true,
                );
            }
            assert!(cache.total_bytes > 256 * 1024);
            assert!(proxy_cache.total_bytes > 256 * 1024);
        }

        resolver.shrink_to_bytes(256 * 1024);

        {
            let mut cache = resolver.cache.lock().unwrap();
            let proxy_cache = resolver.proxy_cache.lock().unwrap();
            assert!(cache.total_bytes <= 256 * 1024);
            assert!(proxy_cache.total_bytes <= 256 * 1024);
            assert_eq!(cache.max_bytes, CACHE_BYTES);
            assert_eq!(proxy_cache.max_bytes, CACHE_BYTES);

            for i in 40..80u32 {
                cache.insert(
                    format!("cache-{i}").into_bytes(),
                    vec![1u8; 8 * 1024],
                    60,
                    true,
                );
            }
            assert!(cache.total_bytes > 256 * 1024);
            assert!(cache.total_bytes <= CACHE_BYTES);
        }
    }

    #[tokio::test]
    async fn doh_and_dot_pool_eviction_and_retry_on_stale_connection() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let pool: ConnPool<clyntis_protocol::BoxStream> = ConnPool::default();
        let key = "tls://dns.test:853";

        // 1. Reuse healthy pooled DoT stream across two exchanges.
        let (client, mut server) = tokio::io::duplex(4096);
        let server_task = tokio::spawn(async move {
            for _ in 0..2 {
                let len = server.read_u16().await.unwrap() as usize;
                let mut req_buf = vec![0; len];
                server.read_exact(&mut req_buf).await.unwrap();
                let mut reply = Message::from_vec(&req_buf).unwrap();
                reply.set_message_type(MessageType::Response);
                let out = reply.to_vec().unwrap();
                server.write_u16(out.len() as u16).await.unwrap();
                server.write_all(&out).await.unwrap();
            }
        });
        pool.push(key, Box::new(client));
        for id in [101u16, 102u16] {
            let mut stream = pool.pop(key).unwrap();
            let reply = Resolver::exchange_stream_ref(
                &mut stream,
                &make_query("pool.test.", id, RecordType::A),
            )
            .await
            .unwrap();
            assert_eq!(reply.id(), id);
            pool.push(key, stream);
        }
        assert_eq!(pool.len_for(key), 1);
        server_task.await.unwrap();

        // 2. Stale/EOF pooled DoT stream fails and is evicted (not pushed back).
        let (stale_client, stale_server) = tokio::io::duplex(64);
        drop(stale_server);
        pool.clear();
        pool.push(key, Box::new(stale_client));
        let mut stale = pool.pop(key).unwrap();
        assert!(
            Resolver::exchange_stream_ref(
                &mut stale,
                &make_query("stale.test.", 103, RecordType::A)
            )
            .await
            .is_err()
        );
        assert_eq!(pool.len_for(key), 0);

        // 3. DoH pool: reuse healthy HTTP/1.1 connection and evict EOF connection.
        let (doh_client, doh_server) = tokio::io::duplex(8192);
        let doh_server_task = tokio::spawn(async move {
            let service = hyper::service::service_fn(
                |req: hyper::Request<hyper::body::Incoming>| async move {
                    use http_body_util::BodyExt;
                    let body = req.into_body().collect().await.unwrap().to_bytes();
                    let mut reply = Message::from_vec(&body).unwrap();
                    reply.set_message_type(MessageType::Response);
                    let resp = hyper::Response::builder()
                        .status(200)
                        .header(http::header::CONTENT_TYPE, "application/dns-message")
                        .body(http_body_util::Full::new(bytes::Bytes::from(
                            reply.to_vec().unwrap(),
                        )))
                        .unwrap();
                    Ok::<_, hyper::Error>(resp)
                },
            );
            let _ = hyper::server::conn::http1::Builder::new()
                .serve_connection(hyper_util::rt::TokioIo::new(doh_server), service)
                .await;
        });
        let (sender, conn) = hyper::client::conn::http1::Builder::new()
            .handshake(hyper_util::rt::TokioIo::new(doh_client))
            .await
            .unwrap();
        let driver = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(conn));
        let doh_pool: ConnPool<DohConn> = ConnPool::default();
        let doh_key = "https://dns.test/dns-query";
        doh_pool.push(
            doh_key,
            DohConn::Http1 {
                sender,
                _driver: driver,
            },
        );
        let uri: http::Uri = "https://dns.test/dns-query".parse().unwrap();
        for id in [201u16, 202u16] {
            let req = make_query("doh.test.", id, RecordType::A);
            let wire = req.to_vec().unwrap();
            let mut c = doh_pool.pop(doh_key).unwrap();
            let (msg, keep_alive) = Resolver::send_doh_on(&mut c, &uri, &wire, &req)
                .await
                .unwrap();
            assert_eq!(msg.id(), id);
            assert!(keep_alive);
            doh_pool.push(doh_key, c);
        }
        assert_eq!(doh_pool.len_for(doh_key), 1);

        // Drop server so pooled DoH connection hits EOF and is evicted.
        drop(doh_pool);
        doh_server_task.await.unwrap();
    }

    #[tokio::test]
    async fn doh_singleflight_coalesces_cold_handshakes_and_handles_cancel_or_error() {
        let pool: Arc<ConnPool<DohConn>> = Arc::new(ConnPool::default());
        let server = "https://dns.test/dns-query";
        let uri: http::Uri = server.parse().unwrap();
        let handshakes = Arc::new(AtomicUsize::new(0));
        let server_tasks = Arc::new(Mutex::new(Vec::new()));

        let spawn_doh_conn = {
            let handshakes = Arc::clone(&handshakes);
            let server_tasks = Arc::clone(&server_tasks);
            move || {
                handshakes.fetch_add(1, Ordering::SeqCst);
                let (doh_client, doh_server) = tokio::io::duplex(16384);
                let srv = tokio::spawn(async move {
                    let service = hyper::service::service_fn(
                        |req: hyper::Request<hyper::body::Incoming>| async move {
                            use http_body_util::BodyExt;
                            let body = req.into_body().collect().await.unwrap().to_bytes();
                            let mut reply = Message::from_vec(&body).unwrap();
                            reply.set_message_type(MessageType::Response);
                            let resp = hyper::Response::builder()
                                .status(200)
                                .header(http::header::CONTENT_TYPE, "application/dns-message")
                                .body(http_body_util::Full::new(bytes::Bytes::from(
                                    reply.to_vec().unwrap(),
                                )))
                                .unwrap();
                            Ok::<_, hyper::Error>(resp)
                        },
                    );
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(hyper_util::rt::TokioIo::new(doh_server), service)
                        .await;
                });
                server_tasks.lock().unwrap().push(srv);
                async move {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                    let (sender, conn) = hyper::client::conn::http1::Builder::new()
                        .handshake(hyper_util::rt::TokioIo::new(doh_client))
                        .await
                        .unwrap();
                    let driver = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(conn));
                    DohConn::Http1 {
                        sender,
                        _driver: driver,
                    }
                }
            }
        };

        // 1. Concurrent A + AAAA cold burst performs a single handshake and reuses it.
        let (ready_tx, ready_rx) = tokio::sync::watch::channel(false);
        let barrier = Arc::new(tokio::sync::Barrier::new(2));
        let mut tasks = Vec::new();
        for (idx, kind) in [(0u16, RecordType::A), (1u16, RecordType::AAAA)] {
            let pool = Arc::clone(&pool);
            let uri = uri.clone();
            let barrier = Arc::clone(&barrier);
            let mut ready_rx = ready_rx.clone();
            let spawn_doh_conn = spawn_doh_conn.clone();
            let ready_tx = if idx == 0 {
                Some(ready_tx.clone())
            } else {
                None
            };
            tasks.push(tokio::spawn(async move {
                let req = make_query("burst.test.", 300 + idx, kind);
                let wire = req.to_vec().unwrap();
                barrier.wait().await;
                if idx != 0 {
                    let _ = ready_rx.wait_for(|v| *v).await;
                }
                loop {
                    match pool.pop_or_enter_handshake(server) {
                        AcquireConn::Conn(mut conn) => {
                            let (msg, keep_alive) =
                                Resolver::send_doh_on(&mut conn, &uri, &wire, &req)
                                    .await
                                    .unwrap();
                            if keep_alive {
                                pool.push(server, conn);
                            }
                            return msg.id();
                        }
                        AcquireConn::Lead(guard) => {
                            if let Some(tx) = &ready_tx {
                                let _ = tx.send(true);
                            }
                            let mut doh = spawn_doh_conn().await;
                            let (msg, keep_alive) =
                                Resolver::send_doh_on(&mut doh, &uri, &wire, &req)
                                    .await
                                    .unwrap();
                            if keep_alive {
                                pool.push(server, doh);
                            }
                            guard.finish_ok();
                            return msg.id();
                        }
                        AcquireConn::Wait(mut rx) => loop {
                            if let Some(res) = rx.borrow_and_update().as_ref() {
                                res.as_ref().unwrap();
                                break;
                            }
                            if rx.changed().await.is_err() {
                                break;
                            }
                        },
                    }
                }
            }));
        }
        let mut ids = Vec::new();
        for t in tasks {
            ids.push(t.await.unwrap());
        }
        ids.sort_unstable();
        assert_eq!(ids, vec![300, 301]);
        assert_eq!(handshakes.load(Ordering::SeqCst), 1);
        assert_eq!(pool.len_for(server), 1);
        drop(pool);
        let servers: Vec<_> = server_tasks.lock().unwrap().drain(..).collect();
        for srv in servers {
            srv.await.unwrap();
        }

        // 2. Leader cancellation wakes waiter; leader error propagates to waiter.
        let pool2: ConnPool<DohConn> = ConnPool::default();
        let lead = match pool2.pop_or_enter_handshake(server) {
            AcquireConn::Lead(g) => g,
            _ => panic!("expected Lead"),
        };
        let mut wait_rx = match pool2.pop_or_enter_handshake(server) {
            AcquireConn::Wait(rx) => rx,
            _ => panic!("expected Wait"),
        };
        drop(lead);
        assert!(wait_rx.changed().await.is_err());

        let lead2 = match pool2.pop_or_enter_handshake(server) {
            AcquireConn::Lead(g) => g,
            _ => panic!("expected Lead after cancel"),
        };
        let mut wait_rx2 = match pool2.pop_or_enter_handshake(server) {
            AcquireConn::Wait(rx) => rx,
            _ => panic!("expected Wait"),
        };
        lead2.finish_err(&anyhow::anyhow!("tls handshake failed"));
        assert!(wait_rx2.changed().await.is_ok());
        assert_eq!(
            wait_rx2
                .borrow_and_update()
                .as_ref()
                .unwrap()
                .as_ref()
                .unwrap_err(),
            "tls handshake failed"
        );
    }
}
