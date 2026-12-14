use crate::{PacketIo, SystemTunAddrs, TrySendPacket};
#[cfg(not(target_os = "android"))]
use anyhow::Context;
use anyhow::{Result, ensure};
use async_trait::async_trait;
use std::net::Ipv4Addr;

const RX_POOL_CAP: usize = 128;
const RX_BUF_DEFAULT_CAP: usize = 2048;
const RX_BUF_MAX_CAP: usize = 16384;

pub struct NativeTun {
    device: tun_rs::AsyncDevice,
    system_addrs: Option<SystemTunAddrs>,
    mtu_cap: usize,
    rx_pool: std::sync::Mutex<Vec<Vec<u8>>>,
    #[cfg(target_os = "linux")]
    vnet_hdr: bool,
    #[cfg(target_os = "linux")]
    linux_rx: tokio::sync::Mutex<Option<linux_io::LinuxRxState>>,
    #[cfg(target_os = "linux")]
    linux_tx: tokio::sync::Mutex<Option<linux_io::LinuxTxState>>,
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

    fn take_rx_buf_sized(&self, len: usize) -> Vec<u8> {
        let mut buf = self.take_rx_buf(len);
        buf.resize(len, 0);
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
            "remoteip=198.18.0.2,fdfe:dcba:9876::2",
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

        #[cfg(target_os = "linux")]
        let device = {
            let make_builder = |offload: bool| {
                let mut builder = tun_rs::DeviceBuilder::new()
                    .mtu(mtu)
                    .ipv4("198.18.0.1", 30, v4_peer)
                    .name(name)
                    .offload(offload);
                if ipv6 {
                    builder = builder.ipv6("fdfe:dcba:9876::1", 126);
                }
                builder
            };
            match make_builder(true).build_async() {
                Ok(dev) => dev,
                Err(err) => {
                    tracing::info!(
                        %err,
                        "Linux TUN IFF_VNET_HDR offload unavailable; falling back to standard TUN"
                    );
                    make_builder(false).build_async().context(
                        "cannot open TUN; desktop systems require administrator/root privileges and Windows requires wintun.dll",
                    )?
                }
            }
        };

        #[cfg(not(target_os = "linux"))]
        let device = {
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
            builder.build_async().context("cannot open TUN; desktop systems require administrator/root privileges and Windows requires wintun.dll")?
        };

        let tun_index = device.if_index().ok();
        let tun_name = device.name().ok();
        #[cfg(target_os = "macos")]
        {
            use std::os::fd::AsRawFd;
            darwin_io::tune_utun_socket(device.as_raw_fd(), mtu);
            if ipv6
                && let Some(index) = tun_index
                && let Ok(mut manager) = route_manager::RouteManager::new()
            {
                let route = route_manager::Route::new("fdfe:dcba:9876::".parse()?, 126)
                    .with_if_index(index);
                if let Err(error) = manager.add(&route) {
                    tracing::debug!(%error, "could not add macOS IPv6 TUN /126 subnet route");
                }
            }
        }
        #[cfg(target_os = "linux")]
        if let Some(dev_name) = tun_name.as_deref() {
            let path = format!("/proc/sys/net/ipv4/conf/{dev_name}/rp_filter");
            if let Err(error) = std::fs::write(&path, b"0") {
                tracing::debug!(%path, %error, "could not relax Linux TUN rp_filter");
            }
        }
        let mtu_cap = (mtu as usize).max(RX_BUF_DEFAULT_CAP);
        #[cfg(target_os = "linux")]
        let vnet_hdr = device.tcp_gso();
        #[cfg(target_os = "linux")]
        tracing::info!(vnet_hdr, "opened Linux TUN device");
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
            mtu_cap,
            rx_pool: std::sync::Mutex::new(Vec::new()),
            #[cfg(target_os = "linux")]
            vnet_hdr,
            #[cfg(target_os = "linux")]
            linux_rx: tokio::sync::Mutex::new(
                vnet_hdr.then(|| linux_io::LinuxRxState::new(mtu_cap)),
            ),
            #[cfg(target_os = "linux")]
            linux_tx: tokio::sync::Mutex::new(vnet_hdr.then(linux_io::LinuxTxState::new)),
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
            mtu_cap: 65536,
            rx_pool: std::sync::Mutex::new(Vec::new()),
            #[cfg(target_os = "linux")]
            vnet_hdr: false,
            #[cfg(target_os = "linux")]
            linux_rx: tokio::sync::Mutex::new(None),
            #[cfg(target_os = "linux")]
            linux_tx: tokio::sync::Mutex::new(None),
        })
    }
}
#[async_trait]
impl PacketIo for NativeTun {
    async fn recv(&self, packet: &mut [u8]) -> Result<usize> {
        #[cfg(target_os = "linux")]
        if self.vnet_hdr {
            let mut batch = Vec::with_capacity(1);
            self.recv_many(&mut batch, 1, packet.len()).await?;
            let Some(pkt) = batch.pop() else {
                return Ok(0);
            };
            let n = pkt.len().min(packet.len());
            packet[..n].copy_from_slice(&pkt[..n]);
            self.recycle_recv_buffer(pkt);
            return Ok(n);
        }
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
        #[cfg(target_os = "linux")]
        if self.vnet_hdr {
            let bufs = [
                std::io::IoSlice::new(&linux_io::ZERO_VNET_HDR),
                std::io::IoSlice::new(packet),
            ];
            let expected = linux_io::ZERO_VNET_HDR.len() + packet.len();
            ensure!(
                self.device.send_vectored(&bufs).await? == expected,
                "short TUN packet write"
            );
            return Ok(());
        }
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
        mtu_hint: usize,
    ) -> Result<()> {
        let limit = max_packets.max(1);
        #[cfg(target_os = "macos")]
        {
            use std::os::fd::AsRawFd;
            let buf_len = mtu_hint.max(self.mtu_cap);
            let batch_limit = limit.min(darwin_io::MAX_BATCH);
            let mut first = self.take_rx_buf_sized(buf_len);
            let n = match self.device.recv(&mut first).await {
                Ok(n) => n,
                Err(err) => {
                    self.recycle_recv_buffer(first);
                    return Err(err.into());
                }
            };
            first.truncate(n);
            out.push(first);
            if batch_limit > 1 {
                let rem = batch_limit - 1;
                let mut batch = Vec::with_capacity(rem);
                for _ in 0..rem {
                    batch.push(self.take_rx_buf_sized(buf_len));
                }
                match darwin_io::try_recv_batch(self.device.as_raw_fd(), &mut batch) {
                    Ok(got) => {
                        for pkt in batch.drain(..got) {
                            if pkt.is_empty() {
                                self.recycle_recv_buffer(pkt);
                            } else {
                                out.push(pkt);
                            }
                        }
                        for unused in batch {
                            self.recycle_recv_buffer(unused);
                        }
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                        for unused in batch {
                            self.recycle_recv_buffer(unused);
                        }
                    }
                    Err(err) => {
                        for unused in batch {
                            self.recycle_recv_buffer(unused);
                        }
                        return Err(err.into());
                    }
                }
            }
            return Ok(());
        }
        #[cfg(target_os = "linux")]
        if self.vnet_hdr {
            let mut rx_guard = self.linux_rx.lock().await;
            let rx = rx_guard
                .as_mut()
                .expect("linux_rx initialized when vnet_hdr is enabled");
            while out.len() < limit {
                let Some(pkt) = rx.overflow.pop_front() else {
                    break;
                };
                out.push(pkt);
            }
            if out.is_empty() {
                let n = self
                    .device
                    .recv_multiple(&mut rx.orig_buf, &mut rx.split_bufs, &mut rx.sizes, 0)
                    .await?;
                for (split_buf, &len) in rx.split_bufs.iter().zip(rx.sizes.iter()).take(n) {
                    let mut buf = self.take_rx_buf(len);
                    buf.extend_from_slice(&split_buf[..len]);
                    if out.len() < limit {
                        out.push(buf);
                    } else {
                        rx.overflow.push_back(buf);
                    }
                }
            }
            return Ok(());
        }
        #[cfg(not(target_os = "macos"))]
        {
            let buf_len = mtu_hint.max(self.mtu_cap);
            let mut first = self.take_rx_buf_sized(buf_len);
            let first_len = {
                #[cfg(windows)]
                {
                    loop {
                        let n = match self.device.recv(&mut first).await {
                            Ok(n) => n,
                            Err(err) => {
                                self.recycle_recv_buffer(first);
                                return Err(err.into());
                            }
                        };
                        if !windows_local_discovery_packet(&first[..n]) {
                            break n;
                        }
                    }
                }
                #[cfg(not(windows))]
                {
                    match self.device.recv(&mut first).await {
                        Ok(n) => n,
                        Err(err) => {
                            self.recycle_recv_buffer(first);
                            return Err(err.into());
                        }
                    }
                }
            };
            first.truncate(first_len);
            out.push(first);
            while out.len() < limit {
                let mut buf = self.take_rx_buf_sized(buf_len);
                loop {
                    match self.device.try_recv(&mut buf) {
                        Ok(n) => {
                            #[cfg(windows)]
                            if windows_local_discovery_packet(&buf[..n]) {
                                continue;
                            }
                            buf.truncate(n);
                            out.push(buf);
                            break;
                        }
                        Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                        Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                            self.recycle_recv_buffer(buf);
                            return Ok(());
                        }
                        Err(err) => {
                            self.recycle_recv_buffer(buf);
                            return Err(err.into());
                        }
                    }
                }
            }
            Ok(())
        }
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
        #[cfg(target_os = "linux")]
        if self.vnet_hdr {
            let bufs = [
                std::io::IoSlice::new(&linux_io::ZERO_VNET_HDR),
                std::io::IoSlice::new(&packet),
            ];
            let expected = linux_io::ZERO_VNET_HDR.len() + packet.len();
            return match self.device.try_send_vectored(&bufs) {
                Ok(n) => {
                    ensure!(n == expected, "short TUN packet write");
                    Ok(TrySendPacket::Sent(Some(packet)))
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    Ok(TrySendPacket::Full(packet))
                }
                Err(err) => Err(err.into()),
            };
        }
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
    async fn send_many_owned(&self, packets: &mut [Option<Vec<u8>>]) -> Result<()> {
        #[cfg(target_os = "macos")]
        {
            use std::os::fd::AsRawFd;
            let fd = self.device.as_raw_fd();
            let mut refs = Vec::with_capacity(packets.len());
            for slot in packets.iter() {
                if let Some(pkt) = slot.as_deref() {
                    refs.push(pkt);
                }
            }
            if refs
                .iter()
                .all(|p| p.first().is_some_and(|b| matches!(b >> 4, 4 | 6)))
            {
                let mut offset = 0;
                while offset < refs.len() {
                    let end = (offset + darwin_io::MAX_BATCH).min(refs.len());
                    let chunk = &refs[offset..end];
                    match darwin_io::try_send_batch(fd, chunk) {
                        Ok(sent) => {
                            if sent == 0 {
                                let pkt = chunk[0];
                                ensure!(
                                    self.device.send(pkt).await? == pkt.len(),
                                    "short TUN packet write"
                                );
                                offset += 1;
                            } else {
                                offset += sent;
                            }
                        }
                        Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                            let pkt = chunk[0];
                            ensure!(
                                self.device.send(pkt).await? == pkt.len(),
                                "short TUN packet write"
                            );
                            offset += 1;
                        }
                        Err(err) => return Err(err.into()),
                    }
                }
                return Ok(());
            }
        }
        #[cfg(target_os = "linux")]
        if self.vnet_hdr {
            let count = packets.iter().filter(|s| s.is_some()).count();
            if count > 1 {
                let mut tx_guard = self.linux_tx.lock().await;
                let tx = tx_guard
                    .as_mut()
                    .expect("linux_tx initialized when vnet_hdr is enabled");
                tx.prepare_batch(packets);
                self.device
                    .send_multiple(
                        &mut tx.gro_table,
                        &mut tx.bufs[..count],
                        tun_rs::VIRTIO_NET_HDR_LEN,
                    )
                    .await?;
                return Ok(());
            }
        }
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

#[cfg(target_os = "macos")]
mod darwin_io {
    use std::os::fd::RawFd;

    pub(super) const MAX_BATCH: usize = 32;
    const SYSPROTO_CONTROL: libc::c_int = 2;
    const UTUN_OPT_MAX_PENDING_PACKETS: libc::c_int = 16;
    const AF_INET_HDR: [u8; 4] = [0, 0, 0, libc::AF_INET as u8];
    const AF_INET6_HDR: [u8; 4] = [0, 0, 0, libc::AF_INET6 as u8];

    #[repr(C)]
    struct MsgHdrX {
        msg: libc::msghdr,
        msg_datalen: libc::size_t,
    }

    unsafe extern "C" {
        fn recvmsg_x(
            s: libc::c_int,
            msgp: *mut MsgHdrX,
            cnt: libc::c_uint,
            flags: libc::c_int,
        ) -> libc::ssize_t;
        fn sendmsg_x(
            s: libc::c_int,
            msgp: *const MsgHdrX,
            cnt: libc::c_uint,
            flags: libc::c_int,
        ) -> libc::ssize_t;
    }

    pub(super) fn tune_utun_socket(fd: RawFd, mtu: u16) {
        const SIZES: [libc::c_int; 4] = [
            8 * 1024 * 1024,
            4 * 1024 * 1024,
            2 * 1024 * 1024,
            1024 * 1024,
        ];
        for size in SIZES {
            let rc = unsafe {
                libc::setsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    libc::SO_RCVBUF,
                    (&size as *const libc::c_int).cast(),
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                )
            };
            if rc == 0 {
                break;
            }
        }
        let mut rcvbuf: libc::c_int = 0;
        let mut optlen = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_RCVBUF,
                (&mut rcvbuf as *mut libc::c_int).cast(),
                &mut optlen,
            )
        };
        if rc == 0 && rcvbuf > 0 {
            let pending =
                ((rcvbuf as usize * 7 / 8) / (mtu as usize + 4)).clamp(1, 64) as libc::c_int;
            let rc = unsafe {
                libc::setsockopt(
                    fd,
                    SYSPROTO_CONTROL,
                    UTUN_OPT_MAX_PENDING_PACKETS,
                    (&pending as *const libc::c_int).cast(),
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                )
            };
            if rc != 0 {
                tracing::debug!(
                    error = %std::io::Error::last_os_error(),
                    pending,
                    "could not set UTUN_OPT_MAX_PENDING_PACKETS"
                );
            }
        }
    }

    pub(super) fn try_recv_batch(fd: RawFd, bufs: &mut [Vec<u8>]) -> std::io::Result<usize> {
        let cnt = bufs.len().min(MAX_BATCH);
        if cnt == 0 {
            return Ok(0);
        }
        let mut af_hdrs = [[0u8; 4]; MAX_BATCH];
        let mut iovs: [[libc::iovec; 2]; MAX_BATCH] = unsafe { std::mem::zeroed() };
        let mut msgs: [MsgHdrX; MAX_BATCH] = unsafe { std::mem::zeroed() };
        for i in 0..cnt {
            iovs[i][0] = libc::iovec {
                iov_base: af_hdrs[i].as_mut_ptr().cast(),
                iov_len: 4,
            };
            iovs[i][1] = libc::iovec {
                iov_base: bufs[i].as_mut_ptr().cast(),
                iov_len: bufs[i].len(),
            };
            msgs[i].msg.msg_iov = iovs[i].as_mut_ptr();
            msgs[i].msg.msg_iovlen = 2;
        }
        loop {
            let n = unsafe {
                recvmsg_x(
                    fd,
                    msgs.as_mut_ptr(),
                    cnt as libc::c_uint,
                    libc::MSG_DONTWAIT,
                )
            };
            if n < 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }
            let got = (n as usize).min(cnt);
            for i in 0..got {
                bufs[i].truncate(msgs[i].msg_datalen.saturating_sub(4));
            }
            return Ok(got);
        }
    }

    pub(super) fn try_send_batch(fd: RawFd, packets: &[&[u8]]) -> std::io::Result<usize> {
        let cnt = packets.len().min(MAX_BATCH);
        if cnt == 0 {
            return Ok(0);
        }
        let mut iovs: [[libc::iovec; 2]; MAX_BATCH] = unsafe { std::mem::zeroed() };
        let mut msgs: [MsgHdrX; MAX_BATCH] = unsafe { std::mem::zeroed() };
        for (i, pkt) in packets[..cnt].iter().enumerate() {
            let hdr = match pkt.first().map(|b| b >> 4) {
                Some(4) => &AF_INET_HDR,
                Some(6) => &AF_INET6_HDR,
                _ => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "non-IP packet in utun batch",
                    ));
                }
            };
            iovs[i][0] = libc::iovec {
                iov_base: hdr.as_ptr().cast_mut().cast(),
                iov_len: 4,
            };
            iovs[i][1] = libc::iovec {
                iov_base: pkt.as_ptr().cast_mut().cast(),
                iov_len: pkt.len(),
            };
            msgs[i].msg.msg_iov = iovs[i].as_mut_ptr();
            msgs[i].msg.msg_iovlen = 2;
        }
        loop {
            let n =
                unsafe { sendmsg_x(fd, msgs.as_ptr(), cnt as libc::c_uint, libc::MSG_DONTWAIT) };
            if n < 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }
            return Ok(n as usize);
        }
    }
}

#[cfg(target_os = "linux")]
mod linux_io {
    use std::collections::VecDeque;

    pub(super) const ZERO_VNET_HDR: [u8; tun_rs::VIRTIO_NET_HDR_LEN] =
        [0u8; tun_rs::VIRTIO_NET_HDR_LEN];

    pub(super) struct LinuxRxState {
        pub(super) orig_buf: Vec<u8>,
        pub(super) split_bufs: Vec<Vec<u8>>,
        pub(super) sizes: Vec<usize>,
        pub(super) overflow: VecDeque<Vec<u8>>,
    }

    impl LinuxRxState {
        pub(super) fn new(mtu_cap: usize) -> Self {
            let split_bufs = (0..tun_rs::IDEAL_BATCH_SIZE)
                .map(|i| vec![0u8; if i == 0 { 65535 } else { mtu_cap.max(4096) }])
                .collect();
            Self {
                orig_buf: vec![0u8; tun_rs::VIRTIO_NET_HDR_LEN + 65535],
                split_bufs,
                sizes: vec![0usize; tun_rs::IDEAL_BATCH_SIZE],
                overflow: VecDeque::new(),
            }
        }
    }

    pub(super) struct LinuxTxState {
        pub(super) gro_table: tun_rs::GROTable,
        pub(super) bufs: Vec<Vec<u8>>,
    }

    impl LinuxTxState {
        pub(super) fn new() -> Self {
            Self {
                gro_table: tun_rs::GROTable::default(),
                bufs: Vec::new(),
            }
        }

        pub(super) fn prepare_batch(&mut self, packets: &[Option<Vec<u8>>]) {
            let needed = packets.iter().filter(|s| s.is_some()).count();
            while self.bufs.len() < needed {
                self.bufs
                    .push(Vec::with_capacity(tun_rs::VIRTIO_NET_HDR_LEN + 65535));
            }
            for (buf, pkt) in self.bufs.iter_mut().zip(packets.iter().flatten()) {
                buf.clear();
                buf.extend_from_slice(&ZERO_VNET_HDR);
                buf.extend_from_slice(pkt);
            }
        }
    }
}

#[cfg(all(test, target_os = "macos"))]
mod darwin_io_tests {
    use super::darwin_io;
    use std::os::fd::{FromRawFd, OwnedFd};

    #[test]
    fn recvmsg_x_and_sendmsg_x_roundtrip_datagrams() {
        let mut fds = [-1i32; 2];
        assert_eq!(
            unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_DGRAM, 0, fds.as_mut_ptr()) },
            0
        );
        let tx = unsafe { OwnedFd::from_raw_fd(fds[0]) };
        let rx = unsafe { OwnedFd::from_raw_fd(fds[1]) };
        use std::os::fd::AsRawFd;

        let p1 = [0x45u8, 0, 0, 20, 1, 2, 3, 4];
        let p2 = [0x60u8, 0, 0, 0, 0, 8, 58, 64];
        let p3 = [0x45u8, 0, 0, 28, 9, 8, 7, 6, 5, 4];
        let sent = darwin_io::try_send_batch(tx.as_raw_fd(), &[&p1, &p2, &p3]).unwrap();
        assert_eq!(sent, 3);

        let mut bufs = vec![vec![0u8; 64]; 4];
        let got = darwin_io::try_recv_batch(rx.as_raw_fd(), &mut bufs).unwrap();
        assert_eq!(got, 3);
        assert_eq!(bufs[0], p1);
        assert_eq!(bufs[1], p2);
        assert_eq!(bufs[2], p3);

        let err = darwin_io::try_recv_batch(rx.as_raw_fd(), &mut bufs).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::WouldBlock);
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
