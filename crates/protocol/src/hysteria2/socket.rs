//! The UDP socket under a Hysteria2 QUIC connection. It can scramble every
//! packet with Salamander and hop between server ports; quinn sees one
//! ordinary socket talking to one fixed server address.

use blake2::{Blake2b, Digest, digest::consts::U32};
use quinn::{
    AsyncUdpSocket, Runtime, TokioRuntime, UdpPoller,
    udp::{RecvMeta, Transmit},
};
use rand::{Rng, RngCore};
use std::{
    fmt,
    io::{self, IoSliceMut},
    net::SocketAddr,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll, Waker},
    time::{Duration, Instant},
};

/// Binds a UDP socket that reaches the given server address outside the
/// tunnel (the platform hooks decide how).
pub type Binder = Arc<dyn Fn(SocketAddr) -> io::Result<std::net::UdpSocket> + Send + Sync>;

const SALT: usize = 8;
/// How long the previous UDP socket is kept after a port hop to receive
/// packets still in flight before closing it.
const PREVIOUS_GRACE: Duration = Duration::from_secs(5);

/// Salamander: each packet is an 8-byte random salt followed by the payload
/// XORed with BLAKE2b-256(password || salt).
#[derive(Clone)]
pub struct Salamander {
    password: Vec<u8>,
}
impl Salamander {
    pub fn new(password: &str) -> Self {
        Self {
            password: password.as_bytes().to_vec(),
        }
    }
    fn key(&self, salt: &[u8]) -> [u8; 32] {
        let mut hash = Blake2b::<U32>::new();
        hash.update(&self.password);
        hash.update(salt);
        hash.finalize().into()
    }
    pub fn obfuscate_into(&self, packet: &[u8], out: &mut [u8]) {
        debug_assert_eq!(out.len(), SALT + packet.len());
        rand::thread_rng().fill_bytes(&mut out[..SALT]);
        let key = self.key(&out[..SALT]);
        for (i, byte) in packet.iter().enumerate() {
            out[SALT + i] = byte ^ key[i % key.len()];
        }
    }
    pub fn obfuscate(&self, packet: &[u8]) -> Vec<u8> {
        let mut out = vec![0; SALT + packet.len()];
        self.obfuscate_into(packet, &mut out);
        out
    }
    /// Unscrambles in place, moving the payload to the front; returns its length.
    pub fn deobfuscate(&self, packet: &mut [u8]) -> Option<usize> {
        let len = packet.len().checked_sub(SALT).filter(|&n| n > 0)?;
        let key = self.key(&packet[..SALT]);
        for i in 0..len {
            packet[i] = packet[SALT + i] ^ key[i % key.len()];
        }
        Some(len)
    }
}

struct Sockets {
    current: Arc<dyn AsyncUdpSocket>,
    /// The socket before the last hop, kept briefly for packets still in flight,
    /// along with the instant after which it is dropped.
    previous: Option<(Arc<dyn AsyncUdpSocket>, Instant)>,
    port: u16,
    /// Bumped on every hop so the write poller follows the new socket.
    generation: u64,
    next_hop: Option<Instant>,
    /// quinn's receive task: the new socket has no readiness interest yet,
    /// so a hop has to wake it to poll that socket.
    receiver: Option<Waker>,
}
impl Sockets {
    fn expire_previous(&mut self, now: Instant) -> Option<Arc<dyn AsyncUdpSocket>> {
        if self
            .previous
            .as_ref()
            .is_some_and(|(_, expires)| now >= *expires)
        {
            self.previous.take().map(|(socket, _)| socket)
        } else {
            None
        }
    }
}

/// Compact sorted, merged inclusive port ranges for O(log R) membership checks
/// and uniform random port selection without retaining O(N) per-port vectors.
struct PortSet {
    ranges: Vec<(u16, u16)>,
    total: usize,
}
impl PortSet {
    fn new(ports: &[u16]) -> Self {
        if ports.is_empty() {
            return Self {
                ranges: Vec::new(),
                total: 0,
            };
        }
        let mut sorted = ports.to_vec();
        sorted.sort_unstable();
        sorted.dedup();
        let mut ranges: Vec<(u16, u16)> = Vec::new();
        for port in sorted {
            if let Some(last) = ranges.last_mut()
                && port <= last.1.saturating_add(1)
            {
                last.1 = last.1.max(port);
                continue;
            }
            ranges.push((port, port));
        }
        let total = ranges
            .iter()
            .map(|&(start, end)| usize::from(end) - usize::from(start) + 1)
            .sum();
        Self { ranges, total }
    }

    fn contains(&self, port: u16) -> bool {
        self.ranges
            .binary_search_by(|&(start, end)| {
                if port < start {
                    std::cmp::Ordering::Greater
                } else if port > end {
                    std::cmp::Ordering::Less
                } else {
                    std::cmp::Ordering::Equal
                }
            })
            .is_ok()
    }

    fn random_port(&self, rng: &mut impl Rng) -> Option<u16> {
        if self.total == 0 {
            return None;
        }
        let mut idx = rng.gen_range(0..self.total);
        for &(start, end) in &self.ranges {
            let count = usize::from(end) - usize::from(start) + 1;
            if idx < count {
                return Some(start + idx as u16);
            }
            idx -= count;
        }
        None
    }
}

pub struct Transport {
    /// The address quinn believes it talks to: the first port.
    server: SocketAddr,
    ports: PortSet,
    hop_interval: Option<Duration>,
    obfs: Option<Salamander>,
    bind: Binder,
    sockets: Mutex<Sockets>,
}
impl fmt::Debug for Transport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("hysteria2::Transport")
            .field("server", &self.server)
            .finish_non_exhaustive()
    }
}
/// Jitters `base` into `[base, base * 3 / 2]` so port hops do not fire on a
/// predictable fixed cadence.
fn next_hop_delay(base: Duration) -> Duration {
    let min_ms = base.as_millis().min(u128::from(u64::MAX)) as u64;
    let max_ms = min_ms.saturating_mul(3) / 2;
    if max_ms <= min_ms {
        return base;
    }
    Duration::from_millis(rand::thread_rng().gen_range(min_ms..=max_ms))
}

impl Transport {
    pub fn new(
        server: SocketAddr,
        ports: Vec<u16>,
        hop_interval: Duration,
        obfs: Option<Salamander>,
        bind: Binder,
    ) -> io::Result<Self> {
        let hopping = ports.len() > 1;
        let port_set = PortSet::new(&ports);
        let port = if hopping {
            port_set
                .random_port(&mut rand::thread_rng())
                .unwrap_or_else(|| server.port())
        } else {
            server.port()
        };
        let current = TokioRuntime.wrap_udp_socket(bind(server)?)?;
        Ok(Self {
            server,
            ports: port_set,
            hop_interval: hopping.then_some(hop_interval),
            obfs,
            bind,
            sockets: Mutex::new(Sockets {
                current,
                previous: None,
                port,
                generation: 0,
                next_hop: hopping.then(|| Instant::now() + next_hop_delay(hop_interval)),
                receiver: None,
            }),
        })
    }
    /// Moves to a new local socket and a random server port, as Hysteria
    /// does, so a middlebox throttling one UDP flow loses track of it.
    fn hop_if_due(&self, sockets: &mut Sockets) -> Option<Arc<dyn AsyncUdpSocket>> {
        let (Some(interval), Some(due)) = (self.hop_interval, sockets.next_hop) else {
            return None;
        };
        let now = Instant::now();
        let expired = sockets.expire_previous(now);
        if now < due {
            return expired;
        }
        sockets.next_hop = Some(now + next_hop_delay(interval));
        let socket = match (self.bind)(self.server).and_then(|s| TokioRuntime.wrap_udp_socket(s)) {
            Ok(socket) => socket,
            Err(error) => {
                tracing::debug!(%error, "Hysteria2 port hop skipped");
                return expired;
            }
        };
        let replaced = sockets
            .previous
            .replace((
                std::mem::replace(&mut sockets.current, socket),
                now + PREVIOUS_GRACE,
            ))
            .map(|(old, _)| old);
        sockets.port = self
            .ports
            .random_port(&mut rand::thread_rng())
            .unwrap_or_else(|| self.server.port());
        sockets.generation += 1;
        if let Some(receiver) = sockets.receiver.take() {
            receiver.wake();
        }
        replaced.or(expired)
    }
    /// Turns what one socket received into what quinn expects: the fixed
    /// server address and, under Salamander, the unscrambled packets.
    fn received(&self, bufs: &mut [IoSliceMut<'_>], meta: &mut [RecvMeta], count: usize) {
        for (buf, meta) in bufs.iter_mut().zip(meta.iter_mut()).take(count) {
            if meta.addr.ip() == self.server.ip() && self.ports.contains(meta.addr.port()) {
                meta.addr = self.server;
            }
            let Some(obfs) = &self.obfs else { continue };
            // Coalesced (GRO) packets were each scrambled with their own salt.
            let stride = meta.stride.max(1);
            let mut written = 0;
            let mut new_stride = 0;
            for start in (0..meta.len).step_by(stride) {
                let end = (start + stride).min(meta.len);
                let Some(len) = obfs.deobfuscate(&mut buf[start..end]) else {
                    continue;
                };
                buf.copy_within(start..start + len, written);
                written += len;
                if new_stride == 0 {
                    new_stride = len;
                }
            }
            meta.len = written;
            meta.stride = new_stride.max(1);
        }
    }
}

impl AsyncUdpSocket for Transport {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        let (inner, generation) = {
            let sockets = self.sockets.lock().unwrap_or_else(|e| e.into_inner());
            (
                sockets.current.clone().create_io_poller(),
                sockets.generation,
            )
        };
        Box::pin(Poller {
            transport: self,
            inner,
            generation,
        })
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        let (socket, port, _expired) = {
            let mut sockets = self.sockets.lock().unwrap_or_else(|e| e.into_inner());
            let expired = self.hop_if_due(&mut sockets);
            (sockets.current.clone(), sockets.port, expired)
        };
        let mut destination = transmit.destination;
        if destination == self.server {
            destination.set_port(port);
        }
        match &self.obfs {
            None => socket.try_send(&Transmit {
                destination,
                ..*transmit
            }),
            Some(obfs) => {
                const STACK_MTU: usize = 1536;
                let total = SALT + transmit.contents.len();
                if total <= STACK_MTU {
                    let mut stack = [0u8; STACK_MTU];
                    obfs.obfuscate_into(transmit.contents, &mut stack[..total]);
                    socket.try_send(&Transmit {
                        destination,
                        ecn: transmit.ecn,
                        contents: &stack[..total],
                        segment_size: None,
                        src_ip: transmit.src_ip,
                    })
                } else {
                    let packet = obfs.obfuscate(transmit.contents);
                    socket.try_send(&Transmit {
                        destination,
                        ecn: transmit.ecn,
                        contents: &packet,
                        segment_size: None,
                        src_ip: transmit.src_ip,
                    })
                }
            }
        }
    }

    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let (current, previous, _expired) = {
            let mut sockets = self.sockets.lock().unwrap_or_else(|e| e.into_inner());
            sockets.receiver = Some(cx.waker().clone());
            let expired = if sockets.previous.is_some() {
                sockets.expire_previous(Instant::now())
            } else {
                None
            };
            (
                sockets.current.clone(),
                sockets.previous.as_ref().map(|(socket, _)| socket.clone()),
                expired,
            )
        };
        if let Poll::Ready(result) = current.poll_recv(cx, bufs, meta) {
            let count = result?;
            self.received(bufs, meta, count);
            return Poll::Ready(Ok(count));
        }
        if let Some(previous) = previous {
            match previous.poll_recv(cx, bufs, meta) {
                Poll::Ready(Ok(count)) => {
                    self.received(bufs, meta, count);
                    return Poll::Ready(Ok(count));
                }
                Poll::Ready(Err(_)) => {
                    let _dropped = {
                        let mut sockets = self.sockets.lock().unwrap_or_else(|e| e.into_inner());
                        if sockets
                            .previous
                            .as_ref()
                            .is_some_and(|(socket, _)| Arc::ptr_eq(socket, &previous))
                        {
                            sockets.previous.take()
                        } else {
                            None
                        }
                    };
                }
                Poll::Pending => {}
            }
        }
        Poll::Pending
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.sockets
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .current
            .local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        // Salamander salts each packet, so quinn must hand them over singly.
        match self.obfs {
            Some(_) => 1,
            None => self
                .sockets
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .current
                .max_transmit_segments(),
        }
    }

    fn max_receive_segments(&self) -> usize {
        self.sockets
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .current
            .max_receive_segments()
    }

    fn may_fragment(&self) -> bool {
        self.sockets
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .current
            .may_fragment()
    }
}

/// Write readiness of whichever socket is current.
struct Poller {
    transport: Arc<Transport>,
    inner: Pin<Box<dyn UdpPoller>>,
    generation: u64,
}
impl fmt::Debug for Poller {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("hysteria2::Poller").finish_non_exhaustive()
    }
}
impl UdpPoller for Poller {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut Context) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let (current, generation) = {
            let sockets = this
                .transport
                .sockets
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            (sockets.current.clone(), sockets.generation)
        };
        if generation != this.generation {
            this.inner = current.create_io_poller();
            this.generation = generation;
        }
        this.inner.as_mut().poll_writable(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn salamander_round_trips_with_a_fresh_salt_per_packet() {
        let obfs = Salamander::new("secret");
        let packet = b"quic initial packet".repeat(10);
        let first = obfs.obfuscate(&packet);
        let second = obfs.obfuscate(&packet);
        assert_eq!(first.len(), packet.len() + SALT);
        assert_ne!(first, second);
        assert_ne!(&first[SALT..], &packet[..]);
        let mut received = first.clone();
        let len = obfs.deobfuscate(&mut received).unwrap();
        assert_eq!(&received[..len], &packet[..]);
        // The wrong password yields garbage, and a bare salt nothing.
        let mut wrong = first;
        let len = Salamander::new("other").deobfuscate(&mut wrong).unwrap();
        assert_ne!(&wrong[..len], &packet[..]);
        assert_eq!(obfs.deobfuscate(&mut [0; SALT]), None);
    }

    #[test]
    fn salamander_matches_the_reference_key_schedule() {
        // BLAKE2b-256("pw" || salt) XOR payload, as in Hysteria's obfs package.
        let obfs = Salamander::new("pw");
        let mut packet = vec![1, 2, 3, 4, 5, 6, 7, 8];
        packet.extend_from_slice(&[0; 40]);
        let key = obfs.key(&packet[..SALT]);
        let len = obfs.deobfuscate(&mut packet).unwrap();
        assert_eq!(len, 40);
        assert_eq!(&packet[..32], &key[..]);
        assert_eq!(&packet[32..40], &key[..8]);
    }

    #[tokio::test]
    async fn previous_socket_expires_after_grace_period() {
        let bind: Binder = Arc::new(|_| std::net::UdpSocket::bind("127.0.0.1:0"));
        let server: SocketAddr = "127.0.0.1:443".parse().unwrap();
        let transport =
            Transport::new(server, vec![443, 444], Duration::from_secs(30), None, bind).unwrap();
        let now = Instant::now();
        {
            let mut sockets = transport.sockets.lock().unwrap();
            // Force a hop immediately.
            sockets.next_hop = Some(now);
            transport.hop_if_due(&mut sockets);
            assert!(sockets.previous.is_some());
            // Before grace period elapses, previous socket is still retained.
            assert!(
                sockets
                    .expire_previous(now + PREVIOUS_GRACE - Duration::from_secs(1))
                    .is_none()
            );
            assert!(sockets.previous.is_some());
            // Once grace period elapses, previous socket is dropped.
            assert!(
                sockets
                    .expire_previous(now + PREVIOUS_GRACE + Duration::from_millis(1))
                    .is_some()
            );
            assert!(sockets.previous.is_none());
        }
    }

    #[test]
    fn hop_interval_is_jittered_within_expected_range() {
        let base = Duration::from_secs(20);
        let max = Duration::from_secs(30);
        for _ in 0..64 {
            let delay = next_hop_delay(base);
            assert!(delay >= base && delay <= max, "unexpected delay {delay:?}");
        }
        assert_eq!(next_hop_delay(Duration::ZERO), Duration::ZERO);
    }

    #[test]
    fn port_set_collapses_wide_ranges_and_checks_membership() {
        let mut ports: Vec<u16> = (20_000..=50_000).collect();
        ports.extend([443, 8443, 443, 25_000, 65_535]);
        let set = PortSet::new(&ports);
        assert_eq!(
            set.ranges,
            vec![(443, 443), (8443, 8443), (20_000, 50_000), (65_535, 65_535)]
        );
        assert!(set.contains(443));
        assert!(set.contains(8443));
        assert!(set.contains(20_000));
        assert!(set.contains(35_123));
        assert!(set.contains(50_000));
        assert!(set.contains(65_535));
        assert!(!set.contains(0));
        assert!(!set.contains(444));
        assert!(!set.contains(19_999));
        assert!(!set.contains(50_001));
        assert!(!set.contains(65_534));
        let mut rng = rand::thread_rng();
        for _ in 0..64 {
            let p = set.random_port(&mut rng).unwrap();
            assert!(set.contains(p));
        }
    }
}
