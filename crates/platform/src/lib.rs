//! Host-owned networking. Embedded cores never change routes or process state.
use anyhow::Result;
use async_trait::async_trait;
use std::{net::SocketAddr, sync::Arc};
#[cfg(any(target_os = "windows", target_os = "macos", target_os = "linux"))]
pub mod desktop;
#[cfg(target_os = "macos")]
pub mod macos_dns;
#[cfg(target_os = "macos")]
pub const MACOS_TUN_DNS_IP: std::net::Ipv4Addr = std::net::Ipv4Addr::new(198, 19, 255, 254);
#[cfg(any(
    target_os = "windows",
    target_os = "macos",
    target_os = "linux",
    target_os = "android"
))]
pub mod native;

pub trait PlatformHooks: Send + Sync + std::fmt::Debug {
    /// Called before connect/send. Android hosts protect this socket from VPN
    /// capture; desktop hosts may bind the physical interface. Failure is fatal.
    fn protect_socket(&self, socket: &socket2::Socket) -> Result<()>;
    fn egress_description(&self, _destination: SocketAddr) -> Option<String> {
        None
    }
    fn prepare_socket(
        &self,
        socket: &socket2::Socket,
        _destination: Option<SocketAddr>,
    ) -> Result<()> {
        self.protect_socket(socket)
    }
}
#[derive(Debug, Default)]
pub struct DefaultHooks;
impl PlatformHooks for DefaultHooks {
    fn protect_socket(&self, _: &socket2::Socket) -> Result<()> {
        Ok(())
    }
}
pub type Hooks = Arc<dyn PlatformHooks>;

pub async fn tcp_connect(
    addr: SocketAddr,
    hooks: &dyn PlatformHooks,
) -> Result<tokio::net::TcpStream> {
    tcp_connect_options(addr, hooks, 30, false).await
}
pub async fn tcp_connect_options(
    addr: SocketAddr,
    hooks: &dyn PlatformHooks,
    keep_alive: u64,
    fast_open: bool,
) -> Result<tokio::net::TcpStream> {
    let socket = socket2::Socket::new(
        socket2::Domain::for_address(addr),
        socket2::Type::STREAM,
        Some(socket2::Protocol::TCP),
    )?;
    socket.set_nonblocking(true)?;
    if keep_alive > 0 {
        socket.set_tcp_keepalive(&keepalive(keep_alive))?;
    }
    #[cfg(windows)]
    if fast_open {
        use std::os::windows::io::AsRawSocket;
        use windows_sys::Win32::Networking::WinSock::{IPPROTO_TCP, TCP_FASTOPEN, setsockopt};
        let enabled: i32 = 1;
        let result = unsafe {
            setsockopt(
                socket.as_raw_socket() as _,
                IPPROTO_TCP,
                TCP_FASTOPEN,
                (&enabled as *const i32).cast(),
                std::mem::size_of::<i32>() as i32,
            )
        };
        if result != 0 {
            tracing::debug!("TCP Fast Open unavailable; using normal TCP handshake");
        }
    }
    #[cfg(not(windows))]
    let _ = fast_open;
    hooks.prepare_socket(&socket, Some(addr))?;
    let stream: std::net::TcpStream = socket.into();
    let socket = tokio::net::TcpSocket::from_std_stream(stream);
    let stream = socket.connect(addr).await.map_err(|error| {
        tracing::debug!(%addr, egress = ?hooks.egress_description(addr), %error, "physical TCP connection failed");
        error
    })?;
    stream.set_nodelay(true)?;
    Ok(stream)
}
/// Unanswered probes before a peer counts as dead.
#[cfg(not(windows))]
const KEEPALIVE_PROBES: u32 = 3;
/// Seconds between unanswered probes, at most.
const KEEPALIVE_PROBE_INTERVAL: u64 = 15;
/// Longest silence before probing on desktops. Profiles written for other
/// clients set `keep-alive-interval: 1800`, which left a dead peer holding
/// its relay and TUN flow for half an hour. iOS keeps the configured value:
/// there each probe wakes the radio.
#[cfg(not(target_os = "ios"))]
const KEEPALIVE_IDLE_MAX: u64 = 300;
/// Keepalive that probes after `idle` seconds of silence. Later probes only
/// go out while the peer stays silent, so a short interval costs nothing on a
/// live connection; with the system's probe count (8 on Darwin) and the iOS
/// idle of 300 s as interval, a dead peer took 45 minutes to notice, holding
/// its relay, TUN flow and buffers that long.
fn keepalive(idle: u64) -> socket2::TcpKeepalive {
    #[cfg(not(target_os = "ios"))]
    let idle = idle.min(KEEPALIVE_IDLE_MAX);
    let keepalive = socket2::TcpKeepalive::new()
        .with_time(std::time::Duration::from_secs(idle))
        .with_interval(std::time::Duration::from_secs(
            idle.min(KEEPALIVE_PROBE_INTERVAL),
        ));
    // Windows before 10 1703 rejects TCP_KEEPCNT; it probes 10 times.
    #[cfg(not(windows))]
    let keepalive = keepalive.with_retries(KEEPALIVE_PROBES);
    keepalive
}

/// Applies platform-appropriate TCP keepalive probes to an accepted/connected stream.
pub fn configure_tcp_keepalive(stream: &tokio::net::TcpStream, idle_secs: u64) -> Result<()> {
    let sock = socket2::SockRef::from(stream);
    sock.set_tcp_keepalive(&keepalive(idle_secs))?;
    Ok(())
}
pub fn udp_bind(addr: SocketAddr, hooks: &dyn PlatformHooks) -> Result<tokio::net::UdpSocket> {
    udp_bind_for(addr, None, hooks)
}
pub fn udp_bind_for(
    addr: SocketAddr,
    destination: Option<SocketAddr>,
    hooks: &dyn PlatformHooks,
) -> Result<tokio::net::UdpSocket> {
    let socket = socket2::Socket::new(
        socket2::Domain::for_address(addr),
        socket2::Type::DGRAM,
        Some(socket2::Protocol::UDP),
    )?;
    socket.set_nonblocking(true)?;
    hooks.prepare_socket(&socket, Some(destination.unwrap_or(addr)))?;
    socket.bind(&addr.into())?;
    Ok(tokio::net::UdpSocket::from_std(socket.into())?)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SystemTunAddrs {
    pub local_v4: std::net::Ipv4Addr,
    pub peer_v4: std::net::Ipv4Addr,
    pub local_v6: std::net::Ipv6Addr,
    pub peer_v6: std::net::Ipv6Addr,
    /// OS interface index for `IP_BOUND_IF`/`IPV6_BOUND_IF` on Darwin and
    /// `IP_UNICAST_IF`/`IPV6_UNICAST_IF` on Windows.
    pub tun_index: Option<u32>,
    /// OS interface name for `SO_BINDTODEVICE` on Linux.
    pub tun_name: Option<String>,
    /// True when local listeners must bind `0.0.0.0` / `[::]` (iOS
    /// NetworkExtension starts the core after `setTunnelNetworkSettings`
    /// assigns `198.18.0.2` / `fdfe:dcba:9876::2` and resolves `tun_index`
    /// for `IP_BOUND_IF`/`IPV6_BOUND_IF`, while `bind_unspecified` keeps IPv6
    /// listeners working across dynamic IPv6 toggles on network changes).
    pub bind_unspecified: bool,
    /// When true, `TcpNatTable` starts in `ReturnPath::Unconfirmed` and falls
    /// back cleanly to userspace TCP if local kernel SYN-ACK does not return.
    pub verify_return_path: bool,
    #[doc(hidden)]
    pub loopback_test: bool,
}

/// Binds a socket to the given TUN interface (`IP_BOUND_IF` / `SO_BINDTODEVICE` / `IP_UNICAST_IF`).
pub fn bind_socket_to_interface(
    socket: &socket2::Socket,
    ipv6: bool,
    tun_index: Option<u32>,
    tun_name: Option<&str>,
) -> Result<()> {
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    {
        let _ = tun_name;
        if let Some(index) = tun_index.and_then(std::num::NonZeroU32::new) {
            if ipv6 {
                socket.bind_device_by_index_v6(Some(index))?;
            } else {
                socket.bind_device_by_index_v4(Some(index))?;
            }
        }
    }
    #[cfg(target_os = "linux")]
    {
        let _ = (ipv6, tun_index);
        if let Some(name) = tun_name
            && let Err(err) = socket.bind_device(Some(name.as_bytes()))
        {
            if err.kind() == std::io::ErrorKind::PermissionDenied {
                tracing::debug!(%err, interface = name, "lacking CAP_NET_RAW for SO_BINDTODEVICE");
            } else {
                return Err(err.into());
            }
        }
    }
    #[cfg(windows)]
    {
        let _ = tun_name;
        if let Some(index) = tun_index {
            use std::os::windows::io::AsRawSocket;
            use windows_sys::Win32::Networking::WinSock::{
                IP_UNICAST_IF, IPPROTO_IP, IPPROTO_IPV6, IPV6_UNICAST_IF, WSAGetLastError,
                setsockopt,
            };
            let (level, option, value) = if ipv6 {
                (IPPROTO_IPV6, IPV6_UNICAST_IF, index)
            } else {
                (IPPROTO_IP, IP_UNICAST_IF, index.to_be())
            };
            let result = unsafe {
                setsockopt(
                    socket.as_raw_socket() as usize,
                    level,
                    option,
                    (&value as *const u32).cast(),
                    4,
                )
            };
            if result != 0 {
                return Err(std::io::Error::from_raw_os_error(unsafe { WSAGetLastError() }).into());
            }
        }
    }
    #[cfg(not(any(target_os = "macos", target_os = "ios", target_os = "linux", windows)))]
    let _ = (socket, ipv6, tun_index, tun_name);
    Ok(())
}

/// Finds the OS interface index that currently owns `target` via `getifaddrs`.
#[cfg(target_vendor = "apple")]
pub fn find_interface_index_for_ipv4(target: std::net::Ipv4Addr) -> Option<u32> {
    let mut addrs: *mut libc::ifaddrs = std::ptr::null_mut();
    if unsafe { libc::getifaddrs(&mut addrs) } != 0 || addrs.is_null() {
        return None;
    }
    struct Guard(*mut libc::ifaddrs);
    impl Drop for Guard {
        fn drop(&mut self) {
            unsafe { libc::freeifaddrs(self.0) };
        }
    }
    let _guard = Guard(addrs);
    let target_be = u32::from(target).to_be();
    let mut cur = addrs;
    while !cur.is_null() {
        let ifa = unsafe { &*cur };
        if !ifa.ifa_addr.is_null()
            && !ifa.ifa_name.is_null()
            && i32::from(unsafe { (*ifa.ifa_addr).sa_family }) == libc::AF_INET
        {
            let sin = unsafe { &*(ifa.ifa_addr.cast::<libc::sockaddr_in>()) };
            if sin.sin_addr.s_addr == target_be {
                let idx = unsafe { libc::if_nametoindex(ifa.ifa_name) };
                if idx > 0 {
                    return Some(idx);
                }
            }
        }
        cur = ifa.ifa_next;
    }
    None
}

pub enum TrySendPacket {
    /// Sent immediately. `Some(buf)` returns the buffer for caller pool
    /// recycling; `None` means the implementation took ownership of `buf`.
    Sent(Option<Vec<u8>>),
    /// Queue or device would block; retry via `send_owned`.
    Full(Vec<u8>),
    /// Output closed.
    Closed(Vec<u8>),
}

#[async_trait]
pub trait PacketIo: Send + Sync {
    /// Exactly one raw IP packet, without a Darwin address-family prefix.
    async fn recv(&self, packet: &mut [u8]) -> Result<usize>;
    async fn send(&self, packet: &[u8]) -> Result<()>;
    fn system_tun_addrs(&self) -> Option<SystemTunAddrs> {
        None
    }
    async fn recv_many(
        &self,
        out: &mut Vec<Vec<u8>>,
        _max_packets: usize,
        mtu_hint: usize,
    ) -> Result<()> {
        let mut buf = vec![0u8; mtu_hint.max(65535)];
        let n = self.recv(&mut buf).await?;
        buf.truncate(n);
        out.push(buf);
        Ok(())
    }
    fn recycle_recv_buffer(&self, _buf: Vec<u8>) {}
    fn try_send_owned(&self, packet: Vec<u8>) -> Result<TrySendPacket> {
        Ok(TrySendPacket::Full(packet))
    }
    async fn send_owned(&self, packet: Vec<u8>) -> Result<Option<Vec<u8>>> {
        self.send(&packet).await?;
        Ok(Some(packet))
    }
    /// Sends a batch of raw IP packets. Each `Some(buf)` slot contains a packet
    /// to transmit; implementations that copy/write via a syscall leave `Some(buf)`
    /// in place for caller recycling, while implementations that transfer ownership
    /// `.take()` the slot leaving `None`.
    async fn send_many_owned(&self, packets: &mut [Option<Vec<u8>>]) -> Result<()> {
        for slot in packets.iter_mut() {
            let Some(packet) = slot.take() else {
                continue;
            };
            match self.try_send_owned(packet)? {
                TrySendPacket::Sent(recycled) => *slot = recycled,
                TrySendPacket::Full(bytes) => *slot = self.send_owned(bytes).await?,
                TrySendPacket::Closed(bytes) => {
                    *slot = Some(bytes);
                    anyhow::bail!("packet channel closed");
                }
            }
        }
        Ok(())
    }
}

#[cfg(all(test, unix))]
mod keepalive_tests {
    use super::*;
    use std::time::Duration;

    fn applied(idle: u64) -> (Duration, Duration, u32) {
        let socket = socket2::Socket::new(
            socket2::Domain::IPV4,
            socket2::Type::STREAM,
            Some(socket2::Protocol::TCP),
        )
        .unwrap();
        socket.set_tcp_keepalive(&keepalive(idle)).unwrap();
        (
            socket.tcp_keepalive_time().unwrap(),
            socket.tcp_keepalive_interval().unwrap(),
            socket.tcp_keepalive_retries().unwrap(),
        )
    }

    #[test]
    fn dead_peers_are_noticed_minutes_after_the_idle_period() {
        // iOS: probing starts after 300 s of silence as before, but a dead
        // peer is given up after 3 × 15 s more instead of 8 × 300 s.
        assert_eq!(
            applied(300),
            (Duration::from_secs(300), Duration::from_secs(15), 3)
        );
        // Desktops keep their 30 s idle period.
        assert_eq!(
            applied(30),
            (Duration::from_secs(30), Duration::from_secs(15), 3)
        );
        // A configured period under the probe interval is not lengthened.
        assert_eq!(
            applied(10),
            (Duration::from_secs(10), Duration::from_secs(10), 3)
        );
        // Desktops do not wait half an hour on a long configured period.
        assert_eq!(
            applied(1800),
            (Duration::from_secs(300), Duration::from_secs(15), 3)
        );
    }
}

#[cfg(all(test, target_vendor = "apple"))]
mod apple_interface_tests {
    use super::*;

    #[test]
    fn find_interface_index_for_ipv4_resolves_loopback_and_binds_socket() {
        let idx = find_interface_index_for_ipv4(std::net::Ipv4Addr::LOCALHOST)
            .expect("loopback interface index must resolve");
        assert!(idx > 0);
        let socket = socket2::Socket::new(
            socket2::Domain::IPV4,
            socket2::Type::STREAM,
            Some(socket2::Protocol::TCP),
        )
        .unwrap();
        bind_socket_to_interface(&socket, false, Some(idx), None).unwrap();
    }
}
