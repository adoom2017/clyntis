use crate::{PacketIo, SystemTunAddrs, TrySendPacket};
#[cfg(not(target_os = "android"))]
use anyhow::Context;
use anyhow::{Result, ensure};
use async_trait::async_trait;
use std::net::Ipv4Addr;

const RX_POOL_CAP: usize = 64;
const RX_BUF_DEFAULT_CAP: usize = 2048;
const RX_BUF_MAX_CAP: usize = 4096;

pub struct NativeTun {
    device: tun_rs::AsyncDevice,
    system_addrs: Option<SystemTunAddrs>,
    rx_scratch: tokio::sync::Mutex<Vec<u8>>,
    rx_pool: std::sync::Mutex<Vec<Vec<u8>>>,
}

impl NativeTun {
    fn take_rx_buf(&self, min_len: usize) -> Vec<u8> {
        let mut buf = self
            .rx_pool
            .lock()
            .unwrap()
            .pop()
            .unwrap_or_else(|| Vec::with_capacity(min_len.max(RX_BUF_DEFAULT_CAP)));
        buf.clear();
        if buf.capacity() < min_len {
            buf.reserve(min_len);
        }
        buf
    }
}

#[cfg(windows)]
fn windows_local_discovery_packet(packet: &[u8]) -> bool {
    match packet.first().map(|byte| byte >> 4) {
        Some(4) if packet.len() >= 20 => {
            let destination = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);
            destination.is_multicast() || destination.is_broadcast()
        }
        Some(6) if packet.len() >= 40 => packet[24] == 0xff,
        _ => false,
    }
}

#[cfg(windows)]
fn ensure_windows_tun_loopback_firewall_rule() {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    const RULE_NAME: &str = "Clyntis TUN Loopback";

    let Ok(exe) = std::env::current_exe() else {
        tracing::debug!("cannot resolve current_exe for Windows TUN loopback firewall rule");
        return;
    };
    let program = exe.to_string_lossy();
    let _ = std::process::Command::new("netsh")
        .args([
            "advfirewall",
            "firewall",
            "delete",
            "rule",
            &format!("name={RULE_NAME}"),
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .output();
    match std::process::Command::new("netsh")
        .args([
            "advfirewall",
            "firewall",
            "add",
            "rule",
            &format!("name={RULE_NAME}"),
            "dir=in",
            "action=allow",
            "protocol=TCP",
            &format!("program={program}"),
            "localip=198.18.0.1,fdfe:dcba:9876::1",
            "enable=yes",
            "profile=any",
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
    {
        Ok(out) if !out.status.success() => {
            tracing::debug!(
                status = %out.status,
                stderr = %String::from_utf8_lossy(&out.stderr).trim(),
                "could not add Windows TUN loopback firewall rule"
            );
        }
        Err(error) => {
            tracing::debug!(%error, "could not invoke netsh for Windows TUN loopback firewall rule");
        }
        Ok(_) => {}
    }
}

impl NativeTun {
    #[cfg(not(target_os = "android"))]
    pub fn open(name: &str, mtu: u16, ipv6: bool) -> Result<Self> {
        ensure!((1280..=9000).contains(&mtu), "TUN MTU must be 1280..9000");
        #[cfg(windows)]
        ensure_windows_tun_loopback_firewall_rule();
        #[cfg(target_os = "macos")]
        let v4_peer = Some("198.18.0.2");
        #[cfg(not(target_os = "macos"))]
        let v4_peer: Option<&str> = None;
        let mut builder = tun_rs::DeviceBuilder::new()
            .mtu(mtu)
            .ipv4("198.18.0.1", 30, v4_peer);
        if ipv6 {
            builder = builder.ipv6("fdfe:dcba:9876::1", 126);
        }
        #[cfg(target_os = "macos")]
        if name != "clyntis" {
            builder = builder.name(name);
        }
        #[cfg(not(target_os = "macos"))]
        {
            builder = builder.name(name);
        }
        #[cfg(windows)]
        {
            builder = builder.wintun_log(false);
        }
        let device = builder.build_async().context("cannot open TUN; desktop systems require administrator/root privileges and Windows requires wintun.dll")?;
        let tun_index = device.if_index().ok();
        let tun_name = device.name().ok();
        #[cfg(target_os = "macos")]
        if ipv6
            && let Some(index) = tun_index
            && let Ok(mut manager) = route_manager::RouteManager::new()
        {
            let route =
                route_manager::Route::new("fdfe:dcba:9876::".parse()?, 126).with_if_index(index);
            if let Err(error) = manager.add(&route) {
                tracing::debug!(%error, "could not add macOS IPv6 TUN /126 subnet route");
            }
        }
        #[cfg(target_os = "linux")]
        if let Some(dev_name) = tun_name.as_deref() {
            let path = format!("/proc/sys/net/ipv4/conf/{dev_name}/rp_filter");
            if let Err(error) = std::fs::write(&path, b"0") {
                tracing::debug!(%path, %error, "could not relax Linux TUN rp_filter");
            }
        }
        Ok(Self {
            device,
            system_addrs: Some(SystemTunAddrs {
                local_v4: Ipv4Addr::new(198, 18, 0, 1),
                peer_v4: Ipv4Addr::new(198, 18, 0, 2),
                local_v6: "fdfe:dcba:9876::1".parse().unwrap(),
                peer_v6: "fdfe:dcba:9876::2".parse().unwrap(),
                tun_index,
                tun_name,
                bind_unspecified: false,
                verify_return_path: true,
                loopback_test: false,
            }),
            rx_scratch: tokio::sync::Mutex::new(vec![0u8; 65536]),
            rx_pool: std::sync::Mutex::new(Vec::new()),
        })
    }
    #[cfg(not(target_os = "android"))]
    pub fn name(&self) -> Result<String> {
        Ok(self.device.name()?)
    }
    #[cfg(not(target_os = "android"))]
    pub fn index(&self) -> Result<u32> {
        Ok(self.device.if_index()?)
    }
    /// Assigns another IPv4 address (/32, point-to-point on macOS) so local
    /// programs see it in `getifaddrs`. It goes with the interface when the
    /// process exits.
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    pub fn add_alias(&self, address: Ipv4Addr) -> Result<()> {
        Ok(self.device.add_address_v4(address, 32u8)?)
    }
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    pub fn remove_alias(&self, address: Ipv4Addr) -> Result<()> {
        Ok(self.device.remove_address(address.into())?)
    }
    /// The descriptor must be an exclusively owned, configured layer-3 TUN fd.
    /// Ownership transfers even if conversion fails. Call within a Tokio runtime.
    #[cfg(unix)]
    pub fn from_owned_fd(fd: std::os::fd::OwnedFd) -> Result<Self> {
        use std::os::fd::IntoRawFd;
        // tun-rs takes ownership of the descriptor and closes it on drop/error.
        Ok(Self {
            device: unsafe { tun_rs::AsyncDevice::from_fd(fd.into_raw_fd()) }?,
            system_addrs: None,
            rx_scratch: tokio::sync::Mutex::new(vec![0u8; 65536]),
            rx_pool: std::sync::Mutex::new(Vec::new()),
        })
    }
}
#[async_trait]
impl PacketIo for NativeTun {
    async fn recv(&self, packet: &mut [u8]) -> Result<usize> {
        #[cfg(windows)]
        loop {
            let size = self.device.recv(packet).await?;
            // Apps also advertise on the Wintun interface (e.g. Steam's
            // ff02::1:27036 discovery). This is local-link traffic, not a
            // proxy flow. Re-sending it can select Wintun again and recurse;
            // IP_UNICAST_IF does not select the multicast interface.
            if !windows_local_discovery_packet(&packet[..size]) {
                return Ok(size);
            }
        }
        #[cfg(not(windows))]
        {
            Ok(self.device.recv(packet).await?)
        }
    }
    async fn send(&self, packet: &[u8]) -> Result<()> {
        ensure!(
            self.device.send(packet).await? == packet.len(),
            "short TUN packet write"
        );
        Ok(())
    }
    fn system_tun_addrs(&self) -> Option<SystemTunAddrs> {
        self.system_addrs.clone()
    }
    async fn recv_many(
        &self,
        out: &mut Vec<Vec<u8>>,
        max_packets: usize,
        _mtu_hint: usize,
    ) -> Result<()> {
        let limit = max_packets.max(1);
        let mut scratch = self.rx_scratch.lock().await;
        let first = self.recv(&mut scratch).await?;
        let mut buf = self.take_rx_buf(first);
        buf.extend_from_slice(&scratch[..first]);
        out.push(buf);
        while out.len() < limit {
            match self.device.try_recv(&mut scratch) {
                Ok(n) => {
                    #[cfg(windows)]
                    if windows_local_discovery_packet(&scratch[..n]) {
                        continue;
                    }
                    let mut buf = self.take_rx_buf(n);
                    buf.extend_from_slice(&scratch[..n]);
                    out.push(buf);
                }
                Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(err) => return Err(err.into()),
            }
        }
        Ok(())
    }
    fn recycle_recv_buffer(&self, mut buf: Vec<u8>) {
        if buf.capacity() > RX_BUF_MAX_CAP {
            return;
        }
        let mut pool = self.rx_pool.lock().unwrap();
        if pool.len() < RX_POOL_CAP {
            buf.clear();
            pool.push(buf);
        }
    }
    fn try_send_owned(&self, packet: Vec<u8>) -> Result<TrySendPacket> {
        match self.device.try_send(&packet) {
            Ok(n) => {
                ensure!(n == packet.len(), "short TUN packet write");
                Ok(TrySendPacket::Sent(Some(packet)))
            }
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                Ok(TrySendPacket::Full(packet))
            }
            Err(err) => Err(err.into()),
        }
    }
    async fn send_owned(&self, packet: Vec<u8>) -> Result<Option<Vec<u8>>> {
        self.send(&packet).await?;
        Ok(Some(packet))
    }
}

#[cfg(all(test, windows))]
mod windows_tests {
    use super::windows_local_discovery_packet;

    fn ipv4(destination: [u8; 4]) -> Vec<u8> {
        let mut packet = vec![0; 28];
        packet[0] = 0x45;
        packet[9] = 17;
        packet[16..20].copy_from_slice(&destination);
        packet[22..24].copy_from_slice(&27036u16.to_be_bytes());
        packet
    }

    fn ipv6(destination: &str) -> Vec<u8> {
        let mut packet = vec![0; 48];
        packet[0] = 0x60;
        packet[6] = 17;
        packet[24..40]
            .copy_from_slice(&destination.parse::<std::net::Ipv6Addr>().unwrap().octets());
        packet[42..44].copy_from_slice(&27036u16.to_be_bytes());
        packet
    }

    #[test]
    fn steam_discovery_and_mdns_stay_out_of_windows_proxy_flows() {
        for packet in [
            ipv4([255, 255, 255, 255]),
            ipv4([224, 0, 0, 251]),
            ipv6("ff02::1"),
            ipv6("ff02::fb"),
        ] {
            assert!(windows_local_discovery_packet(&packet));
        }
    }

    #[test]
    fn unicast_steam_dns_and_fake_ip_traffic_reaches_the_core() {
        for packet in [
            ipv4([103, 28, 54, 101]),
            ipv4([192, 168, 2, 1]),
            ipv4([28, 0, 0, 2]),
            ipv6("2404:3fc0:a:100::4"),
            ipv6("fdfe:dcba:9876::2"),
        ] {
            assert!(!windows_local_discovery_packet(&packet));
        }
        for packet in [vec![], vec![0x45; 19], vec![0x60; 39], vec![0xff; 40]] {
            assert!(!windows_local_discovery_packet(&packet));
        }
    }
}
