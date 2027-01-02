use super::*;
use async_trait::async_trait;
use clyntis_config::Config as CoreConfig;
use std::net::SocketAddr;
use tokio::sync::Mutex;

thread_local! {
    /// A budget for this thread's packet loop (`#[tokio::test]` runs it on
    /// the test's thread): small limits without hundreds of sockets.
    pub(super) static BUDGET: std::cell::Cell<Option<Budget>> = const { std::cell::Cell::new(None) };
}

struct Packets {
    receiver: Mutex<mpsc::Receiver<Vec<u8>>>,
    sender: mpsc::Sender<Vec<u8>>,
}
#[async_trait]
impl PacketIo for Packets {
    async fn recv(&self, packet: &mut [u8]) -> Result<usize> {
        let bytes = self
            .receiver
            .lock()
            .await
            .recv()
            .await
            .ok_or_else(|| anyhow::anyhow!("packet channel closed"))?;
        ensure!(bytes.len() <= packet.len(), "packet buffer too small");
        packet[..bytes.len()].copy_from_slice(&bytes);
        Ok(bytes.len())
    }
    async fn send(&self, packet: &[u8]) -> Result<()> {
        self.sender.send(packet.to_vec()).await?;
        Ok(())
    }
}
fn pair() -> (Arc<Packets>, Arc<Packets>) {
    let (a, b) = mpsc::channel(256);
    let (c, d) = mpsc::channel(256);
    (
        Arc::new(Packets {
            receiver: Mutex::new(b),
            sender: c,
        }),
        Arc::new(Packets {
            receiver: Mutex::new(d),
            sender: a,
        }),
    )
}

async fn client(packets: Arc<Packets>, target: SocketAddr, payload: Vec<u8>, tcp: bool) -> Vec<u8> {
    let expected = payload.len();
    client_stream(packets, target, payload, tcp, expected, None).await
}

async fn client_stream(
    packets: Arc<Packets>,
    target: SocketAddr,
    payload: Vec<u8>,
    tcp: bool,
    expected: usize,
    progress: Option<mpsc::UnboundedSender<usize>>,
) -> Vec<u8> {
    let started = Instant::now();
    let now = || NetInstant::from_millis(started.elapsed().as_millis() as i64);
    let (outgoing, mut output) = mpsc::channel(256);
    let mut device = PacketDevice {
        incoming: VecDeque::new(),
        outgoing,
        mtu: 1500,
    };
    let mut config = Config::new(HardwareAddress::Ip);
    config.random_seed = 123;
    let mut iface = Interface::new(config, &mut device, now());
    let source: IpAddress = if target.is_ipv4() {
        "10.0.0.2"
    } else {
        "fd00::2"
    }
    .parse()
    .unwrap();
    iface.update_ip_addrs(|addresses| {
        addresses.push(IpCidr::new(source, 0)).unwrap();
    });
    let remote = IpEndpoint::new(target.ip().into(), target.port());
    let local = IpEndpoint::new(source, 54321);
    let mut sockets = SocketSet::new(vec![]);
    let handle = if tcp {
        let mut socket = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0; Budget::DESKTOP.tcp_buffer]),
            tcp::SocketBuffer::new(vec![0; Budget::DESKTOP.tcp_buffer]),
        );
        socket.connect(iface.context(), remote, local).unwrap();
        sockets.add(socket)
    } else {
        let buffer = || udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 8], vec![0; 65535]);
        let mut socket = udp::Socket::new(buffer(), buffer());
        socket.bind(local).unwrap();
        socket.send_slice(&payload, remote).unwrap();
        sockets.add(socket)
    };
    let mut packet = vec![0; 65535];
    let mut result = vec![];
    let mut sent = 0;
    let mut tick = tokio::time::interval(Duration::from_millis(2));
    let mut fragments = ipv6::Reassembly::default();
    let mut ident = 0;
    loop {
        iface.poll(now(), &mut device, &mut sockets);
        if tcp {
            let socket = sockets.get_mut::<tcp::Socket>(handle);
            assert!(
                started.elapsed() < Duration::from_secs(if progress.is_some() { 900 } else { 8 }),
                "TCP {target} state {:?}, sent {sent}, received {}",
                socket.state(),
                result.len()
            );
            if sent < payload.len() && socket.can_send() {
                sent += socket.send_slice(&payload[sent..]).unwrap();
            }
            while socket.can_recv() {
                socket
                    .recv(|bytes| {
                        result.extend_from_slice(bytes);
                        if let Some(progress) = &progress {
                            let _ = progress.send(result.len());
                        }
                        (bytes.len(), ())
                    })
                    .unwrap();
            }
            if result.len() == expected {
                socket.close();
            }
            if result.len() == expected && !socket.is_open() {
                return result;
            }
        } else {
            let socket = sockets.get_mut::<udp::Socket>(handle);
            assert!(
                started.elapsed() < Duration::from_secs(8),
                "UDP {target} no response"
            );
            if let Ok((bytes, metadata)) = socket.recv() {
                assert_eq!(metadata.endpoint, remote);
                return bytes.to_vec();
            }
        }
        iface.poll(now(), &mut device, &mut sockets);
        while let Ok(packet) = output.try_recv() {
            ident += 1;
            for frame in ipv6::fragment(packet.bytes, 1500, ident).unwrap() {
                packets.send(&frame).await.unwrap();
            }
        }
        tokio::select! {
            n = packets.recv(&mut packet) => {
                let n = n.unwrap();
                if let Some(packet) = fragments.accept(&packet[..n], Instant::now().into()) {
                    device.incoming.push_back(packet.into_owned());
                }
            },
            _ = tick.tick() => {},
        }
    }
}

#[tokio::test]
async fn raw_ip_tcp_udp_ipv4_ipv6_and_half_close() {
    tokio::time::timeout(Duration::from_secs(20), async {
        for host in ["127.0.0.1", "::1"] {
            for tcp in [true, false] {
                let (device, host_io) = pair();
                let mut config = CoreConfig::default();
                config.tun.enable = true;
                let core = Core::new(config, Arc::new(clyntis_platform::DefaultHooks)).unwrap();
                let running = core.start_with_packets(Some(device)).await.unwrap();
                let payload: Vec<u8> = (0..if tcp { 131072 } else { 4000 })
                    .map(|n| (n % 251) as u8)
                    .collect();
                let (target, oracle) = if tcp {
                    let listener =
                        tokio::net::TcpListener::bind(SocketAddr::new(host.parse().unwrap(), 0))
                            .await
                            .unwrap();
                    let target = listener.local_addr().unwrap();
                    let n = payload.len();
                    (
                        target,
                        tokio::spawn(async move {
                            let (mut stream, _) = listener.accept().await.unwrap();
                            let mut bytes = vec![0; n];
                            stream.read_exact(&mut bytes).await.unwrap();
                            stream.write_all(&bytes).await.unwrap();
                            stream.shutdown().await.unwrap();
                            assert_eq!(
                                stream.read_u8().await.unwrap_err().kind(),
                                io::ErrorKind::UnexpectedEof
                            );
                        }),
                    )
                } else {
                    let socket =
                        tokio::net::UdpSocket::bind(SocketAddr::new(host.parse().unwrap(), 0))
                            .await
                            .unwrap();
                    (
                        socket.local_addr().unwrap(),
                        tokio::spawn(async move {
                            let mut bytes = vec![0; 65535];
                            let (n, peer) = socket.recv_from(&mut bytes).await.unwrap();
                            socket.send_to(&bytes[..n], peer).await.unwrap();
                        }),
                    )
                };
                assert_eq!(client(host_io, target, payload.clone(), tcp).await, payload);
                oracle.await.unwrap();
                assert_eq!(
                    core.upload.load(std::sync::atomic::Ordering::Relaxed),
                    payload.len() as u64
                );
                assert_eq!(
                    core.download.load(std::sync::atomic::Ordering::Relaxed),
                    payload.len() as u64
                );
                running.shutdown().await;
            }
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn packet_dns_hijack_returns_fake_ip_without_upstream() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let (device, host_io) = pair();
        let mut config = CoreConfig::default();
        config.tun.enable = true;
        let core = Core::new(config, Arc::new(clyntis_platform::DefaultHooks)).unwrap();
        let running = core.start_with_packets(Some(device)).await.unwrap();
        let mut query = hickory_proto::op::Message::new();
        query.set_id(42).add_query(hickory_proto::op::Query::query(
            hickory_proto::rr::Name::from_ascii("tun.test").unwrap(),
            hickory_proto::rr::RecordType::A,
        ));
        let response = client(
            host_io,
            "8.8.8.8:53".parse().unwrap(),
            query.to_vec().unwrap(),
            false,
        )
        .await;
        let response = hickory_proto::op::Message::from_vec(&response).unwrap();
        assert_eq!(response.id(), 42);
        let hickory_proto::rr::RData::A(address) = response.answers()[0].data() else {
            panic!("expected A");
        };
        assert_eq!(
            core.resolver.original(address.0.into()).as_deref(),
            Some("tun.test")
        );
        running.shutdown().await;
    })
    .await
    .unwrap();
}

// Darwin rejects the intentionally over-limit datagram in sendto(2), before it
// can reach the packet writer behavior covered here on Windows and Linux.
#[cfg(not(target_os = "macos"))]
#[tokio::test]
async fn oversized_ipv6_reply_does_not_stop_packet_delivery() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let (device, host_io) = pair();
        let mut config = CoreConfig::default();
        config.tun.enable = true;
        let core = Core::new(config, Arc::new(clyntis_platform::DefaultHooks)).unwrap();
        let running = core.start_with_packets(Some(device)).await.unwrap();
        let socket = tokio::net::UdpSocket::bind("[::1]:0").await.unwrap();
        let target = socket.local_addr().unwrap();
        let oracle = tokio::spawn(async move {
            let mut query = [0; 4];
            let (_, peer) = socket.recv_from(&mut query).await.unwrap();
            socket.send_to(&vec![1; 65500], peer).await.unwrap();
            socket.send_to(b"pong", peer).await.unwrap();
        });
        assert_eq!(
            client(host_io, target, b"ping".to_vec(), false).await,
            b"pong"
        );
        oracle.await.unwrap();
        running.shutdown().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn udp_upload_does_not_cancel_a_partial_vless_response() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let config = CoreConfig::parse(format!("proxies:\n- name: vless\n  type: vless\n  server: 127.0.0.1\n  port: {}\n  uuid: 11223344-5566-7788-99aa-bbccddeeff00\nrules: ['MATCH,vless']\n", listener.local_addr().unwrap().port()).as_bytes()).unwrap();
        let core = Core::new(config, Arc::new(clyntis_platform::DefaultHooks)).unwrap();
        let flow = Flow { source: "10.0.0.2:12345".parse().unwrap(), target: "192.0.2.1:9999".parse().unwrap(), tcp: false };
        let (input, receiver) = mpsc::channel(16); let (output, mut replies) = mpsc::channel(16);
        let session = tokio::spawn(udp_session(core.clone(), flow, 1, receiver, output, Arc::default()));
        let (mut peer, _) = listener.accept().await.unwrap();
        let mut request = [0; 26]; peer.read_exact(&mut request).await.unwrap();
        peer.write_all(&[0]).await.unwrap();
        input.send(b"one".to_vec()).await.unwrap();
        let mut frame = [0; 5]; peer.read_exact(&mut frame).await.unwrap();
        assert_eq!(&frame, b"\x00\x03one");
        peer.write_all(&[0, 0]).await.unwrap();
        input.send(b"two".to_vec()).await.unwrap();
        peer.read_exact(&mut frame).await.unwrap();
        assert_eq!(&frame, b"\x00\x03two");
        peer.write_all(b"\x04pong").await.unwrap();
        assert_eq!(replies.recv().await.unwrap().payload, b"pong");
        core.stop.cancel(); session.await.unwrap().unwrap();
    }).await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn tun_sse_resumes_after_six_minutes_with_tcp_keepalive() {
    let (device, host_io) = pair();
    let mut config = CoreConfig::default();
    config.tun.enable = true;
    let core = Core::new(config, Arc::new(clyntis_platform::DefaultHooks)).unwrap();
    let running = core.start_with_packets(Some(device)).await.unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = listener.local_addr().unwrap();
    let request = b"GET /events HTTP/1.1\r\nHost: localhost\r\n\r\n";
    let first = b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\ndata: first\n\n";
    let last = b"data: resumed\n\n";
    let (progress, mut received) = mpsc::unbounded_channel();
    let client = tokio::spawn(client_stream(
        host_io,
        target,
        request.to_vec(),
        true,
        first.len() + last.len(),
        Some(progress),
    ));
    let (mut server, _) = listener.accept().await.unwrap();
    server
        .read_exact(&mut vec![0; request.len()])
        .await
        .unwrap();
    server.write_all(first).await.unwrap();
    while received.recv().await.unwrap() < first.len() {}
    // Keep polling both TCP stacks so their keepalive probes are acknowledged,
    // but send no application bytes for longer than the former idle cutoff.
    for _ in 0..12 {
        tokio::time::advance(Duration::from_secs(30)).await;
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(
            !client.is_finished(),
            "TUN closed a live idle SSE connection"
        );
    }
    assert_eq!(core.connections().len(), 1, "idle SSE relay was removed");
    server.write_all(last).await.unwrap();
    server.shutdown().await.unwrap();
    let bytes = tokio::time::timeout(Duration::from_secs(5), client)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(bytes, [first.as_slice(), last.as_slice()].concat());
    assert_eq!(server.read(&mut [0]).await.unwrap(), 0);
    running.shutdown().await;
}

/// macOS ACKs every few segments, not each one. smoltcp sends one segment per
/// socket per egress pass, so the loop must keep transmitting after each
/// wakeup; sending one or two segments per ACK capped downloads near 10 MB/s
/// (this test took ~10 s). Run in release with `--nocapture` for MB/s.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tun_download_keeps_up_with_sparse_host_acks() {
    const TOTAL: usize = 16 * 1024 * 1024;
    const ACK_EVERY: u64 = 8;
    let (device, host_io) = pair();
    let mut config = CoreConfig::default();
    config.tun.enable = true;
    let core = Core::new(config, Arc::new(clyntis_platform::DefaultHooks)).unwrap();
    let running = core.start_with_packets(Some(device)).await.unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        // One segment per write, as an upstream socket is read from a NIC.
        let segment = [7u8; 1448];
        let mut sent = 0;
        while sent < TOTAL {
            let n = segment.len().min(TOTAL - sent);
            stream.write_all(&segment[..n]).await.unwrap();
            sent += n;
            tokio::task::yield_now().await;
        }
        stream.shutdown().await.unwrap();
    });
    let started = Instant::now();
    let now = || NetInstant::from_millis(started.elapsed().as_millis() as i64);
    let (outgoing, mut output) = mpsc::channel(1024);
    let mut device = PacketDevice {
        incoming: VecDeque::new(),
        outgoing,
        mtu: 1500,
    };
    let mut iface = Interface::new(Config::new(HardwareAddress::Ip), &mut device, now());
    let source: IpAddress = "10.0.0.2".parse().unwrap();
    iface.update_ip_addrs(|a| a.push(IpCidr::new(source, 0)).unwrap());
    let mut sockets = SocketSet::new(vec![]);
    // A host kernel's autotuned receive window.
    let mut socket = tcp::Socket::new(
        tcp::SocketBuffer::new(vec![0; 4 << 20]),
        tcp::SocketBuffer::new(vec![0; 64 * 1024]),
    );
    socket
        .connect(
            iface.context(),
            IpEndpoint::new(target.ip().into(), target.port()),
            IpEndpoint::new(source, 54321),
        )
        .unwrap();
    let handle = sockets.add(socket);
    let mut packet = vec![0; 65535];
    let mut received = 0;
    let mut acks = 0u64;
    // A withheld ACK goes out on a delayed-ACK timer, like the host's.
    let mut held: Option<(Vec<u8>, Instant)> = None;
    while received < TOTAL {
        iface.poll(now(), &mut device, &mut sockets);
        let socket = sockets.get_mut::<tcp::Socket>(handle);
        while socket.can_recv() {
            received += socket.recv(|b| (b.len(), b.len())).unwrap();
        }
        iface.poll(now(), &mut device, &mut sockets);
        while let Ok(packet) = output.try_recv() {
            let packet = packet.bytes;
            let pure_ack = Ipv4Packet::new_checked(&packet[..])
                .ok()
                .and_then(|ip| {
                    TcpPacket::new_checked(ip.payload())
                        .ok()
                        .map(|tcp| tcp.payload().is_empty() && !tcp.syn() && !tcp.fin())
                })
                .unwrap_or(false);
            if pure_ack {
                acks += 1;
                if !acks.is_multiple_of(ACK_EVERY) {
                    held = Some((packet, Instant::now()));
                    continue;
                }
            }
            held = None;
            host_io.send(&packet).await.unwrap();
        }
        if let Some((packet, at)) = &held
            && at.elapsed() >= Duration::from_millis(40)
        {
            host_io.send(packet).await.unwrap();
            held = None;
        }
        let wait = iface
            .poll_delay(now(), &sockets)
            .map_or(Duration::from_millis(5), |d| {
                Duration::from_micros(d.total_micros())
            })
            .min(Duration::from_millis(5));
        if let Ok(n) = tokio::time::timeout(wait, host_io.recv(&mut packet)).await {
            device.incoming.push_back(packet[..n.unwrap()].to_vec());
        }
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "TUN download stalled at {received} of {TOTAL} bytes"
        );
    }
    println!(
        "TUN download with sparse ACKs: {:.1} MB/s",
        TOTAL as f64 / started.elapsed().as_secs_f64() / 1e6
    );
    running.shutdown().await;
}

#[test]
fn port_unreachable_quotes_the_flow_with_valid_checksums() {
    use smoltcp::wire::{Icmpv4Packet, Icmpv6Packet};
    let v4 = Flow {
        source: IpEndpoint::new("198.18.0.2".parse().unwrap(), 52805),
        target: IpEndpoint::new("117.88.123.99".parse().unwrap(), 443),
        tcp: false,
    };
    let bytes = port_unreachable(&v4).unwrap();
    let ip = Ipv4Packet::new_checked(&bytes[..]).unwrap();
    assert!(ip.verify_checksum());
    assert_eq!(
        (ip.src_addr().to_string(), ip.dst_addr().to_string()),
        ("117.88.123.99".into(), "198.18.0.2".into())
    );
    assert_eq!(ip.next_header(), IpProtocol::Icmp);
    let icmp = Icmpv4Packet::new_checked(ip.payload()).unwrap();
    assert!(icmp.verify_checksum());
    assert_eq!((u8::from(icmp.msg_type()), icmp.msg_code()), (3, 3));
    let quoted = Ipv4Packet::new_checked(icmp.data()).unwrap();
    assert!(quoted.verify_checksum());
    let udp = UdpPacket::new_unchecked(quoted.payload());
    assert_eq!((udp.src_port(), udp.dst_port()), (52805, 443));

    let v6 = Flow {
        source: IpEndpoint::new("fdfe:dcba:9876::2".parse().unwrap(), 40000),
        target: IpEndpoint::new("2001:db8::1".parse().unwrap(), 443),
        tcp: false,
    };
    let bytes = port_unreachable(&v6).unwrap();
    let ip = Ipv6Packet::new_checked(&bytes[..]).unwrap();
    assert_eq!(ip.next_header(), IpProtocol::Icmpv6);
    let icmp = Icmpv6Packet::new_checked(ip.payload()).unwrap();
    assert!(icmp.verify_checksum(&ip.src_addr(), &ip.dst_addr()));
    assert_eq!((u8::from(icmp.msg_type()), icmp.msg_code()), (1, 4));
}

#[tokio::test]
async fn rejected_udp_gets_port_unreachable_at_once() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let (device, host_io) = pair();
        let mut config = CoreConfig::default();
        config.tun.enable = true;
        config.rules = vec!["DST-PORT,443,REJECT".into(), "MATCH,DIRECT".into()];
        let core = Core::new(config, Arc::new(clyntis_platform::DefaultHooks)).unwrap();
        let running = core.start_with_packets(Some(device)).await.unwrap();
        let app = [10, 0, 0, 2];
        let remote = [203, 0, 113, 9];
        let datagram = |port: u16| {
            let mut udp = Vec::new();
            udp.extend(port.to_be_bytes());
            udp.extend(443u16.to_be_bytes());
            udp.extend(12u16.to_be_bytes());
            udp.extend([0, 0]);
            udp.extend(b"quic");
            let mut packet = ipv4_header(app, remote, 17, udp.len());
            packet.extend(udp);
            packet
        };
        // The first datagram is routed and rejected; a retry is refused at
        // once, without routing it again.
        for _ in 0..2 {
            host_io.send(&datagram(50000)).await.unwrap();
            let mut reply = vec![0; 1500];
            let n = host_io.recv(&mut reply).await.unwrap();
            let ip = Ipv4Packet::new_checked(&reply[..n]).unwrap();
            assert_eq!(ip.next_header(), IpProtocol::Icmp);
            assert_eq!(ip.src_addr().octets(), remote);
            let icmp = smoltcp::wire::Icmpv4Packet::new_checked(ip.payload()).unwrap();
            assert_eq!((u8::from(icmp.msg_type()), icmp.msg_code()), (3, 3));
        }
        running.shutdown().await;
    })
    .await
    .unwrap();
}

/// Reads packets from the TUN until `wanted` accepts one, or panics.
async fn wait_for(host_io: &Packets, mut wanted: impl FnMut(&[u8]) -> bool) -> Vec<u8> {
    let mut buffer = vec![0; 65535];
    loop {
        let n = tokio::time::timeout(Duration::from_secs(5), host_io.recv(&mut buffer))
            .await
            .expect("no matching packet")
            .unwrap();
        if wanted(&buffer[..n]) {
            return buffer[..n].to_vec();
        }
    }
}

fn udp_datagram(source: ([u8; 4], u16), target: ([u8; 4], u16), payload: &[u8]) -> Vec<u8> {
    let mut udp = Vec::new();
    udp.extend(source.1.to_be_bytes());
    udp.extend(target.1.to_be_bytes());
    udp.extend(((8 + payload.len()) as u16).to_be_bytes());
    udp.extend([0, 0]);
    udp.extend(payload);
    let mut packet = ipv4_header(source.0, target.0, 17, udp.len());
    packet.extend(udp);
    packet
}

/// The UDP payload sent to `port`, if `packet` is one.
fn udp_reply_to(packet: &[u8], port: u16) -> Option<Vec<u8>> {
    let ip = Ipv4Packet::new_checked(packet).ok()?;
    (ip.next_header() == IpProtocol::Udp).then_some(())?;
    let udp = UdpPacket::new_checked(ip.payload()).ok()?;
    (udp.dst_port() == port).then(|| udp.payload().to_vec())
}

/// Whether `packet` is ICMP port unreachable for a datagram from `port`.
fn unreachable_for(packet: &[u8], port: u16) -> bool {
    let Ok(ip) = Ipv4Packet::new_checked(packet) else {
        return false;
    };
    if ip.next_header() != IpProtocol::Icmp {
        return false;
    }
    let Ok(icmp) = smoltcp::wire::Icmpv4Packet::new_checked(ip.payload()) else {
        return false;
    };
    let Ok(quoted) = Ipv4Packet::new_checked(icmp.data()) else {
        return false;
    };
    (u8::from(icmp.msg_type()), icmp.msg_code()) == (3, 3)
        && UdpPacket::new_unchecked(quoted.payload()).src_port() == port
}

/// With every data session taken, a new flow gets an ICMP error at once
/// instead of silence, existing flows keep working, and DNS still answers
/// from the sessions kept for it.
#[tokio::test]
async fn full_udp_sessions_refuse_new_flows_but_keep_old_ones_and_dns() {
    BUDGET.set(Some(Budget {
        max_udp: udp_table::DNS_RESERVE + 4,
        max_ports: 8,
        trace_above: 0,
        shed_above: 0,
        close_above: 0,
        ..Budget::DESKTOP
    }));
    tokio::time::timeout(Duration::from_secs(20), async {
        let echo = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_port = echo.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut buffer = [0; 1500];
            while let Ok((n, from)) = echo.recv_from(&mut buffer).await {
                let _ = echo.send_to(&buffer[..n], from).await;
            }
        });
        let (device, host_io) = pair();
        let mut config = CoreConfig::default();
        config.tun.enable = true;
        let core = Core::new(config, Arc::new(clyntis_platform::DefaultHooks)).unwrap();
        let running = core.start_with_packets(Some(device)).await.unwrap();
        let app = [10, 0, 0, 2];
        let echo_at = ([127, 0, 0, 1], echo_port);
        for port in 40000..40004 {
            host_io
                .send(&udp_datagram((app, port), echo_at, b"ping"))
                .await
                .unwrap();
            wait_for(&host_io, |packet| udp_reply_to(packet, port).is_some()).await;
        }
        // Every data session is taken: the next flow is told so at once.
        host_io
            .send(&udp_datagram((app, 40004), echo_at, b"ping"))
            .await
            .unwrap();
        wait_for(&host_io, |packet| unreachable_for(packet, 40004)).await;
        // The flows already admitted are untouched.
        host_io
            .send(&udp_datagram((app, 40000), echo_at, b"again"))
            .await
            .unwrap();
        let reply = wait_for(&host_io, |packet| udp_reply_to(packet, 40000).is_some()).await;
        assert_eq!(udp_reply_to(&reply, 40000).unwrap(), b"again");
        // Names still resolve through the hijacked DNS.
        let mut query = hickory_proto::op::Message::new();
        query.set_id(7).add_query(hickory_proto::op::Query::query(
            hickory_proto::rr::Name::from_ascii("busy.test").unwrap(),
            hickory_proto::rr::RecordType::A,
        ));
        let query = query.to_vec().unwrap();
        host_io
            .send(&udp_datagram((app, 39999), ([8, 8, 8, 8], 53), &query))
            .await
            .unwrap();
        let answer = wait_for(&host_io, |packet| udp_reply_to(packet, 39999).is_some()).await;
        let answer =
            hickory_proto::op::Message::from_vec(&udp_reply_to(&answer, 39999).unwrap()).unwrap();
        assert_eq!(answer.id(), 7);
        running.shutdown().await;
    })
    .await
    .unwrap();
    BUDGET.set(None);
}

/// A new flow's opening burst (QUIC sends a window of datagrams) reaches its
/// session before the session first runs, and its replies come back as a
/// burst too: none of either may be dropped.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_udp_burst_opening_a_flow_gets_every_reply() {
    const BURST: u32 = 64;
    tokio::time::timeout(Duration::from_secs(10), async {
        let echo = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_port = echo.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut buffer = [0; 1500];
            while let Ok((n, from)) = echo.recv_from(&mut buffer).await {
                let _ = echo.send_to(&buffer[..n], from).await;
            }
        });
        let (device, host_io) = pair();
        let mut config = CoreConfig::default();
        config.tun.enable = true;
        let core = Core::new(config, Arc::new(clyntis_platform::DefaultHooks)).unwrap();
        let running = core.start_with_packets(Some(device)).await.unwrap();
        for sequence in 0..BURST {
            let mut payload = vec![0; 1200];
            payload[..4].copy_from_slice(&sequence.to_be_bytes());
            host_io
                .send(&udp_datagram(
                    ([10, 0, 0, 2], 40100),
                    ([127, 0, 0, 1], echo_port),
                    &payload,
                ))
                .await
                .unwrap();
        }
        let mut answered = std::collections::BTreeSet::new();
        while answered.len() < BURST as usize {
            let reply = wait_for(&host_io, |p| udp_reply_to(p, 40100).is_some()).await;
            let payload = udp_reply_to(&reply, 40100).unwrap();
            answered.insert(u32::from_be_bytes(payload[..4].try_into().unwrap()));
        }
        running.shutdown().await;
    })
    .await
    .expect("datagrams of the burst or their replies were dropped");
}

#[tokio::test]
async fn non_unicast_udp_targets_are_ignored_without_creating_sessions() {
    assert!(is_non_unicast_udp_target("224.0.0.251".parse().unwrap()));
    assert!(is_non_unicast_udp_target(
        "239.255.255.250".parse().unwrap()
    ));
    assert!(is_non_unicast_udp_target(
        "255.255.255.255".parse().unwrap()
    ));
    assert!(is_non_unicast_udp_target("0.0.0.0".parse().unwrap()));
    assert!(is_non_unicast_udp_target("ff02::fb".parse().unwrap()));
    assert!(!is_non_unicast_udp_target("1.1.1.1".parse().unwrap()));
    assert!(!is_non_unicast_udp_target(
        "2606:4700::1111".parse().unwrap()
    ));

    let v4_app: IpAddress = "10.0.0.2".parse().unwrap();
    let v6_app: IpAddress = "fd00::2".parse().unwrap();
    assert!(is_invalid_tun_flow(v4_app, "224.0.0.251".parse().unwrap()));
    assert!(is_invalid_tun_flow(
        v4_app,
        "255.255.255.255".parse().unwrap()
    ));
    assert!(is_invalid_tun_flow(v4_app, "0.0.0.0".parse().unwrap()));
    assert!(is_invalid_tun_flow(v6_app, "ff02::fb".parse().unwrap()));
    assert!(is_invalid_tun_flow(v6_app, "::".parse().unwrap()));
    assert!(is_invalid_tun_flow(
        v6_app,
        "::ffff:1.1.1.1".parse().unwrap()
    ));
    assert!(is_invalid_tun_flow(
        "::ffff:10.0.0.2".parse().unwrap(),
        "2606:4700::1111".parse().unwrap()
    ));
    assert!(is_invalid_tun_flow(
        "224.0.0.1".parse().unwrap(),
        "1.1.1.1".parse().unwrap()
    ));
    assert!(!is_invalid_tun_flow(v4_app, "1.1.1.1".parse().unwrap()));
    assert!(!is_invalid_tun_flow(v4_app, "127.0.0.1".parse().unwrap()));
    assert!(!is_invalid_tun_flow(v6_app, "::1".parse().unwrap()));

    let tcp_syn = |src: ([u8; 4], u16), dst: ([u8; 4], u16)| {
        let mut tcp = vec![0u8; 20];
        tcp[0..2].copy_from_slice(&src.1.to_be_bytes());
        tcp[2..4].copy_from_slice(&dst.1.to_be_bytes());
        tcp[12] = 5 << 4;
        tcp[13] = 0x02;
        let mut pkt = ipv4_header(src.0, dst.0, 6, tcp.len());
        pkt.extend(tcp);
        pkt
    };

    tokio::time::timeout(Duration::from_secs(5), async {
        let (device, host_io) = pair();
        let mut config = CoreConfig::default();
        config.tun.enable = true;
        let core = Core::new(config, Arc::new(clyntis_platform::DefaultHooks)).unwrap();
        let running = core.start_with_packets(Some(device)).await.unwrap();
        let app = [10, 0, 0, 2];
        host_io
            .send(&udp_datagram(
                (app, 5353),
                ([224, 0, 0, 251], 5353),
                b"mdns",
            ))
            .await
            .unwrap();
        host_io
            .send(&udp_datagram(
                (app, 1900),
                ([239, 255, 255, 250], 1900),
                b"ssdp",
            ))
            .await
            .unwrap();
        host_io
            .send(&udp_datagram(
                (app, 60000),
                ([255, 255, 255, 255], 60000),
                b"bcast",
            ))
            .await
            .unwrap();
        host_io
            .send(&tcp_syn((app, 51000), ([224, 0, 0, 251], 80)))
            .await
            .unwrap();
        host_io
            .send(&tcp_syn((app, 51001), ([255, 255, 255, 255], 80)))
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(core.connection_count(), 0);
        running.shutdown().await;
    })
    .await
    .unwrap();
}

#[tokio::test(start_paused = true)]
async fn unreplied_udp_session_expires_faster_than_replied_session() {
    let sink = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let sink_addr = sink.local_addr().unwrap();
    let core = Core::new(
        CoreConfig::default(),
        Arc::new(clyntis_platform::DefaultHooks),
    )
    .unwrap();
    let flow = Flow {
        source: "10.0.0.2:41000".parse().unwrap(),
        target: IpEndpoint::new(sink_addr.ip().into(), sink_addr.port()),
        tcp: false,
    };
    let (input, receiver) = mpsc::channel(4);
    let (output, _replies) = mpsc::channel(4);
    let drops = Arc::new(Drops::default());
    let session = tokio::spawn(udp_session_with_hijack(
        core.clone(),
        flow,
        1,
        false,
        Some(b"probe".to_vec()),
        receiver,
        output,
        drops,
    ));
    tokio::time::advance(Duration::from_secs(19)).await;
    tokio::task::yield_now().await;
    assert!(!session.is_finished());
    tokio::time::advance(Duration::from_secs(2)).await;
    tokio::task::yield_now().await;
    session.await.unwrap().unwrap();
    drop(input);
}

#[tokio::test]
async fn downlink_only_udp_session_stays_alive_past_udp_idle() {
    BUDGET.set(Some(Budget {
        udp_idle: Duration::from_millis(250),
        udp_unreplied_idle: Duration::from_millis(80),
        trace_above: 0,
        shed_above: 0,
        close_above: 0,
        ..Budget::DESKTOP
    }));
    tokio::time::timeout(Duration::from_secs(5), async {
        let echo = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo.local_addr().unwrap();
        let (ping_tx, mut ping_rx) = mpsc::channel::<SocketAddr>(1);
        tokio::spawn(async move {
            let mut buf = [0u8; 64];
            let (n, peer) = echo.recv_from(&mut buf).await.unwrap();
            let _ = ping_tx.send(peer).await;
            let _ = echo.send_to(&buf[..n], peer).await;
            // Keep sending downlink packets every 100ms without any new uplink
            // (total 400ms > 250ms udp_idle).
            for _ in 0..4 {
                tokio::time::sleep(Duration::from_millis(100)).await;
                let _ = echo.send_to(b"downlink", peer).await;
            }
        });
        let core = Core::new(
            CoreConfig::default(),
            Arc::new(clyntis_platform::DefaultHooks),
        )
        .unwrap();
        let flow = Flow {
            source: "10.0.0.2:41001".parse().unwrap(),
            target: IpEndpoint::new(echo_addr.ip().into(), echo_addr.port()),
            tcp: false,
        };
        let (_input, receiver) = mpsc::channel(4);
        let (output, mut replies) = mpsc::channel(16);
        let drops = Arc::new(Drops::default());
        let session = tokio::spawn(udp_session_with_hijack(
            core.clone(),
            flow,
            1,
            false,
            Some(b"hello".to_vec()),
            receiver,
            output,
            drops,
        ));
        let _ = ping_rx.recv().await.unwrap();
        assert_eq!(replies.recv().await.unwrap().payload, b"hello");
        for _ in 0..4 {
            let reply = replies.recv().await.unwrap();
            assert_eq!(reply.payload, b"downlink");
        }
        assert!(
            !session.is_finished(),
            "downlink-active UDP session expired despite replies"
        );
        core.stop.cancel();
        session.await.unwrap().unwrap();
    })
    .await
    .unwrap();
    BUDGET.set(None);
}

#[tokio::test]
async fn direct_udp_multiplexes_targets_from_one_source_port_restores_fake_ip_and_rejects_blocked()
{
    tokio::time::timeout(Duration::from_secs(10), async {
        let (device, host_io) = pair();
        let mut config = CoreConfig::default();
        config.tun.enable = true;
        config.hosts.insert(
            "fake-direct.test".into(),
            clyntis_config::Strings::One("127.0.0.1".into()),
        );
        config.rules = vec![
            "DOMAIN,blocked-direct.test,REJECT".into(),
            "DST-PORT,4444,REJECT".into(),
            "MATCH,DIRECT".into(),
        ];
        let core = Core::new(config, Arc::new(clyntis_platform::DefaultHooks)).unwrap();
        let running = core.start_with_packets(Some(device)).await.unwrap();

        let observed_peers = Arc::new(std::sync::Mutex::new(std::collections::HashSet::new()));
        let mut echo_ports = Vec::new();
        for _ in 0..9 {
            let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            echo_ports.push(sock.local_addr().unwrap().port());
            let peers = observed_peers.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 1500];
                while let Ok((n, peer)) = sock.recv_from(&mut buf).await {
                    peers.lock().unwrap().insert(peer);
                    let _ = sock.send_to(&buf[..n], peer).await;
                }
            });
        }

        let app = [10, 0, 0, 2];
        let src_port = 54321u16;
        let mut expected_bytes = 0u64;

        // 8 distinct literal UDP targets from the SAME source port share 1 OS socket & 1 Tracker.
        for (idx, &port) in echo_ports[..8].iter().enumerate() {
            let payload = format!("peer-{idx}");
            expected_bytes += payload.len() as u64;
            host_io
                .send(&udp_datagram(
                    (app, src_port),
                    ([127, 0, 0, 1], port),
                    payload.as_bytes(),
                ))
                .await
                .unwrap();
            let reply = wait_for(&host_io, |pkt| {
                let Ok(ip) = Ipv4Packet::new_checked(pkt) else {
                    return false;
                };
                if ip.next_header() != IpProtocol::Udp {
                    return false;
                }
                let Ok(udp) = UdpPacket::new_checked(ip.payload()) else {
                    return false;
                };
                udp.src_port() == port && udp.dst_port() == src_port
            })
            .await;
            assert_eq!(udp_reply_to(&reply, src_port).unwrap(), payload.as_bytes());
        }
        assert_eq!(
            observed_peers.lock().unwrap().len(),
            1,
            "all direct targets from one source port must share one OS UDP socket"
        );
        assert_eq!(
            core.connection_count(),
            1,
            "multiplexed direct targets must share one traffic::Tracker"
        );

        // Fake-IP target routed to DIRECT reuses the same OS socket and rewrites the reply source back to the Fake-IP.
        let mut query = hickory_proto::op::Message::new();
        query.set_id(99).add_query(hickory_proto::op::Query::query(
            hickory_proto::rr::Name::from_ascii("fake-direct.test").unwrap(),
            hickory_proto::rr::RecordType::A,
        ));
        host_io
            .send(&udp_datagram(
                (app, 55000),
                ([8, 8, 8, 8], 53),
                &query.to_vec().unwrap(),
            ))
            .await
            .unwrap();
        let dns_pkt = wait_for(&host_io, |p| udp_reply_to(p, 55000).is_some()).await;
        let dns_msg =
            hickory_proto::op::Message::from_vec(&udp_reply_to(&dns_pkt, 55000).unwrap()).unwrap();
        let hickory_proto::rr::RData::A(fake_ip) = dns_msg.answers()[0].data() else {
            panic!("expected Fake-IP A answer");
        };
        let fake_octets = fake_ip.0.octets();
        let fake_port = echo_ports[8];
        let fake_payload = b"via-fake-ip";
        expected_bytes += fake_payload.len() as u64;
        host_io
            .send(&udp_datagram(
                (app, src_port),
                (fake_octets, fake_port),
                fake_payload,
            ))
            .await
            .unwrap();
        let fake_reply = wait_for(&host_io, |pkt| {
            let Ok(ip) = Ipv4Packet::new_checked(pkt) else {
                return false;
            };
            if ip.next_header() != IpProtocol::Udp || ip.src_addr().octets() != fake_octets {
                return false;
            }
            let Ok(udp) = UdpPacket::new_checked(ip.payload()) else {
                return false;
            };
            udp.src_port() == fake_port && udp.dst_port() == src_port
        })
        .await;
        assert_eq!(
            udp_reply_to(&fake_reply, src_port).unwrap(),
            fake_payload.to_vec()
        );
        assert_eq!(
            observed_peers.lock().unwrap().len(),
            1,
            "Fake-IP direct target must reuse the same per-source OS socket"
        );
        assert_eq!(core.connection_count(), 1);

        // REJECT rule from the same source port still returns ICMP Port Unreachable.
        host_io
            .send(&udp_datagram(
                (app, src_port),
                ([203, 0, 113, 9], 4444),
                b"blocked",
            ))
            .await
            .unwrap();
        wait_for(&host_io, |p| unreachable_for(p, src_port)).await;

        assert_eq!(
            core.upload.load(std::sync::atomic::Ordering::Relaxed),
            expected_bytes
        );
        assert_eq!(
            core.download.load(std::sync::atomic::Ordering::Relaxed),
            expected_bytes
        );
        running.shutdown().await;
    })
    .await
    .unwrap();
}

#[tokio::test(start_paused = true)]
async fn hosted_udp_session_expires_quic_faster_than_non_quic() {
    struct EchoDatagram {
        tx: mpsc::UnboundedSender<(Target, Vec<u8>)>,
        rx: tokio::sync::Mutex<mpsc::UnboundedReceiver<(Target, Vec<u8>)>>,
    }
    impl EchoDatagram {
        fn new() -> Arc<Self> {
            let (tx, rx) = mpsc::unbounded_channel();
            Arc::new(Self {
                tx,
                rx: tokio::sync::Mutex::new(rx),
            })
        }
    }
    #[async_trait::async_trait]
    impl clyntis_protocol::Datagram for EchoDatagram {
        async fn send(&self, target: &Target, bytes: &[u8]) -> Result<()> {
            let _ = self.tx.send((target.clone(), bytes.to_vec()));
            Ok(())
        }
        async fn recv(&self) -> Result<(Target, Vec<u8>)> {
            self.rx
                .lock()
                .await
                .recv()
                .await
                .ok_or_else(|| anyhow::anyhow!("echo datagram closed"))
        }
    }

    BUDGET.set(Some(Budget {
        udp_idle: Duration::from_secs(60),
        udp_quic_idle: Duration::from_secs(30),
        udp_unreplied_idle: Duration::from_secs(15),
        trace_above: 0,
        shed_above: 0,
        close_above: 0,
        ..Budget::HOSTED
    }));

    let core = Core::new(
        CoreConfig::default(),
        Arc::new(clyntis_platform::DefaultHooks),
    )
    .unwrap();
    let quic_target = Target::new("203.0.113.1", 443).unwrap();
    let voip_target = Target::new("203.0.113.1", 5004).unwrap();
    let quic_session_io = EchoDatagram::new();
    let voip_session_io = EchoDatagram::new();

    let quic_flow = Flow {
        source: "10.0.0.2:42000".parse().unwrap(),
        target: "203.0.113.1:443".parse().unwrap(),
        tcp: false,
    };
    let voip_flow = Flow {
        source: "10.0.0.2:42001".parse().unwrap(),
        target: "203.0.113.1:5004".parse().unwrap(),
        tcp: false,
    };
    let (_q_tx, q_rx) = mpsc::channel(4);
    let (_v_tx, v_rx) = mpsc::channel(4);
    let (q_out, mut q_replies) = mpsc::channel(4);
    let (v_out, mut v_replies) = mpsc::channel(4);
    let drops = Arc::new(Drops::default());

    let mut q_init = VecDeque::new();
    q_init.push_back(b"q".to_vec());
    let mut v_init = VecDeque::new();
    v_init.push_back(b"v".to_vec());

    let quic_task = tokio::spawn(run_udp_datagram_session(
        core.clone(),
        quic_flow,
        1,
        quic_session_io,
        quic_target,
        q_init,
        q_rx,
        q_out,
        drops.clone(),
    ));
    let voip_task = tokio::spawn(run_udp_datagram_session(
        core.clone(),
        voip_flow,
        2,
        voip_session_io,
        voip_target,
        v_init,
        v_rx,
        v_out,
        drops,
    ));

    // Both receive replies so they transition from unreplied (15s) to replied idle limits.
    assert_eq!(q_replies.recv().await.unwrap().payload, b"q");
    assert_eq!(v_replies.recv().await.unwrap().payload, b"v");

    tokio::time::advance(Duration::from_secs(31)).await;
    tokio::task::yield_now().await;
    assert!(
        quic_task.is_finished(),
        "hosted QUIC/443 session must expire after udp_quic_idle (30s)"
    );
    assert!(
        !voip_task.is_finished(),
        "hosted non-443 UDP session must stay alive past 30s"
    );

    tokio::time::advance(Duration::from_secs(30)).await;
    tokio::task::yield_now().await;
    assert!(
        voip_task.is_finished(),
        "hosted non-443 UDP session must expire after udp_idle (60s)"
    );

    quic_task.await.unwrap().unwrap();
    voip_task.await.unwrap().unwrap();
    BUDGET.set(None);
}

/// TUN benchmarks, ignored by default. Run with
/// `cargo test --release -p clyntis-core tun_bench -- --ignored --nocapture --test-threads 1`.
mod tun_bench {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn tun() -> (Arc<Packets>, crate::Running) {
        let (device, host_io) = pair();
        let mut config = CoreConfig::default();
        config.tun.enable = true;
        let core = Core::new(config, Arc::new(clyntis_platform::DefaultHooks)).unwrap();
        let running = core.start_with_packets(Some(device)).await.unwrap();
        (host_io, running)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[ignore]
    async fn tun_bench_tcp_upload() {
        const TOTAL: usize = 64 << 20;
        let (host_io, running) = tun().await;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buffer = vec![0; 64 << 10];
            let mut read = 0;
            while read < TOTAL {
                read += stream.read(&mut buffer).await.unwrap();
            }
            stream.write_all(b"k").await.unwrap();
            stream.shutdown().await.unwrap();
        });
        let started = Instant::now();
        let reply = client_stream(host_io, target, vec![1; TOTAL], true, 1, None).await;
        assert_eq!(reply, b"k");
        println!(
            "TUN TCP upload: {:.1} MB/s",
            TOTAL as f64 / started.elapsed().as_secs_f64() / 1e6
        );
        running.shutdown().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[ignore]
    async fn tun_bench_tcp_download() {
        const TOTAL: usize = 64 << 20;
        let (host_io, running) = tun().await;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = [0; 1];
            stream.read_exact(&mut request).await.unwrap();
            let chunk = vec![7u8; 16 << 10];
            for _ in 0..TOTAL / chunk.len() {
                stream.write_all(&chunk).await.unwrap();
            }
            stream.shutdown().await.unwrap();
        });
        let started = Instant::now();
        let reply = client_stream(host_io, target, vec![1], true, TOTAL, None).await;
        assert_eq!(reply.len(), TOTAL);
        println!(
            "TUN TCP download: {:.1} MB/s",
            TOTAL as f64 / started.elapsed().as_secs_f64() / 1e6
        );
        running.shutdown().await;
    }

    async fn udp_echo() -> SocketAddr {
        let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = server.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buffer = vec![0; 65535];
            loop {
                let (n, peer) = server.recv_from(&mut buffer).await.unwrap();
                let _ = server.send_to(&buffer[..n], peer).await;
            }
        });
        address
    }

    /// One datagram at a time, like DNS: each reply's delay is the latency.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[ignore]
    async fn tun_bench_udp_round_trip() {
        const ROUNDS: usize = 500;
        let (host_io, running) = tun().await;
        let echo = udp_echo().await;
        let mut times = vec![];
        for round in 0..ROUNDS {
            let payload = (round as u32).to_be_bytes();
            let started = Instant::now();
            host_io
                .send(&udp_datagram(
                    ([10, 0, 0, 2], 40000),
                    ([127, 0, 0, 1], echo.port()),
                    &payload,
                ))
                .await
                .unwrap();
            wait_for(&host_io, |p| {
                udp_reply_to(p, 40000).as_deref() == Some(&payload[..])
            })
            .await;
            times.push(started.elapsed());
        }
        times.sort();
        println!(
            "TUN UDP round trip: median {:?}, p99 {:?}, max {:?}",
            times[ROUNDS / 2],
            times[ROUNDS * 99 / 100],
            times[ROUNDS - 1]
        );
        running.shutdown().await;
    }

    /// Up to 64 datagrams in flight, like a QUIC download window.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[ignore]
    async fn tun_bench_udp_burst() {
        const COUNT: u32 = 50_000;
        const WINDOW: u32 = 64;
        let (host_io, running) = tun().await;
        let echo = udp_echo().await;
        let receiver = host_io.clone();
        let (done, mut acked) = mpsc::unbounded_channel::<u32>();
        tokio::spawn(async move {
            let mut buffer = vec![0; 65535];
            while let Ok(n) = receiver.recv(&mut buffer).await {
                if let Some(payload) = udp_reply_to(&buffer[..n], 40001) {
                    let _ = done.send(u32::from_be_bytes(payload[..4].try_into().unwrap()));
                }
            }
        });
        let mut payload = vec![0u8; 1200];
        let started = Instant::now();
        let (mut sent, mut received) = (0u32, 0u32);
        while sent < COUNT {
            while sent < COUNT && sent - received < WINDOW {
                payload[..4].copy_from_slice(&sent.to_be_bytes());
                host_io
                    .send(&udp_datagram(
                        ([10, 0, 0, 2], 40001),
                        ([127, 0, 0, 1], echo.port()),
                        &payload,
                    ))
                    .await
                    .unwrap();
                sent += 1;
            }
            // A lost datagram frees its slot after 20 ms.
            match tokio::time::timeout(Duration::from_millis(20), acked.recv()).await {
                Ok(Some(_)) => received += 1,
                _ => received = received.max(sent.saturating_sub(WINDOW - 1)),
            }
        }
        let mut replies = received;
        while let Ok(Some(_)) = tokio::time::timeout(Duration::from_millis(200), acked.recv()).await
        {
            replies += 1;
        }
        let elapsed = started.elapsed().as_secs_f64();
        println!(
            "TUN UDP burst: {:.1} MB/s each way, {:.0} datagrams/s, {} of {COUNT} answered",
            f64::from(COUNT) * 1200.0 / elapsed / 1e6,
            f64::from(COUNT) / elapsed,
            replies.min(COUNT)
        );
        running.shutdown().await;
    }

    #[cfg(target_vendor = "apple")]
    fn cpu_time() -> Duration {
        let mut usage: libc::rusage = unsafe { std::mem::zeroed() };
        unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut usage) };
        let time = |t: libc::timeval| Duration::new(t.tv_sec as u64, t.tv_usec as u32 * 1000);
        time(usage.ru_utime) + time(usage.ru_stime)
    }

    /// CPU the packet loop spends while no packet arrives.
    #[cfg(target_vendor = "apple")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[ignore]
    async fn tun_bench_idle_cpu() {
        let (host_io, running) = tun().await;
        // One answered DNS-like flow leaves a UDP port behind, as on a host.
        let echo = udp_echo().await;
        host_io
            .send(&udp_datagram(
                ([10, 0, 0, 2], 40002),
                ([127, 0, 0, 1], echo.port()),
                b"ping",
            ))
            .await
            .unwrap();
        wait_for(&host_io, |p| udp_reply_to(p, 40002).is_some()).await;
        tokio::time::sleep(Duration::from_secs(1)).await;
        let (cpu, wall) = (cpu_time(), Instant::now());
        tokio::time::sleep(Duration::from_secs(5)).await;
        let used = cpu_time() - cpu;
        println!(
            "TUN idle: {:?} CPU in {:?} ({:.2}%)",
            used,
            wall.elapsed(),
            used.as_secs_f64() / wall.elapsed().as_secs_f64() * 100.0
        );
        running.shutdown().await;
    }

    #[tokio::test(start_paused = true)]
    async fn admit_routed_udp_enforces_per_source_before_global_eviction() {
        let core = Core::new(
            CoreConfig::parse(b"rules: ['MATCH,DIRECT']\n").unwrap(),
            Arc::new(clyntis_platform::DefaultHooks),
        )
        .unwrap();
        let (outgoing, _outgoing_rx) = mpsc::channel(8);
        let device = PacketDevice {
            incoming: VecDeque::new(),
            outgoing,
            mtu: 1500,
        };
        let (replies, _replies_rx) = mpsc::channel(8);
        let budget = Budget::HOSTED;
        let t0 = Instant::now();
        let now = t0 + udp_table::QUIC_IDLE_EVICT_AFTER;
        let source_a = IpEndpoint::new(IpAddress::v4(10, 0, 0, 2), 40001);
        let source_b = IpEndpoint::new(IpAddress::v4(10, 0, 0, 3), 40002);
        let route_for = |ip: [u8; 4], port: u16| crate::UdpRoute {
            decision: crate::RouteDecision {
                node: "Proxy".into(),
                group: "Proxy".into(),
                rule: "MATCH".into(),
            },
            route_target: Target::new(std::net::Ipv4Addr::from(ip).to_string(), port).unwrap(),
            destination: Target::new(std::net::Ipv4Addr::from(ip).to_string(), port).unwrap(),
        };
        let udp_flow = |source: IpEndpoint, ip: [u8; 4], port: u16| Flow {
            source,
            target: IpEndpoint::new(IpAddress::v4(ip[0], ip[1], ip[2], ip[3]), port),
            tcp: false,
        };

        // Case 1: Heavy source_a is at max_per_source with all-fresh replied flows
        // while the global table is full and source_b has an evictable idle QUIC flow.
        // source_a must be refused without evicting source_b's flow.
        let mut udp = UdpTable::new(udp_table::DNS_RESERVE + 3, 2);
        let mut direct_udp = direct_udp::DirectUdpTable::new(16);
        let drops = Arc::new(Drops::default());
        let mut tasks = JoinSet::new();

        for port in [8001, 8002] {
            let f = udp_flow(source_a, [203, 0, 113, 1], port);
            let (tx, _rx) = mpsc::channel(4);
            let g = udp.insert(f, false, t0, tx, |_| tasks.spawn(std::future::pending()));
            udp.touch_reply(&f, g, now);
        }
        let b_idle = udp_flow(source_b, [203, 0, 113, 2], 443);
        let (tx, _rx) = mpsc::channel(4);
        let g_b = udp.insert(b_idle, false, t0, tx, |_| {
            tasks.spawn(std::future::pending())
        });
        udp.touch_reply(&b_idle, g_b, t0);

        let a_blocked = udp_flow(source_a, [203, 0, 113, 1], 8003);
        let mut packets = VecDeque::new();
        packets.push_back(b"blocked".to_vec());
        admit_routed_udp_session(
            &core,
            &device,
            &mut udp,
            &mut direct_udp,
            a_blocked,
            route_for([203, 0, 113, 1], 8003),
            packets,
            false,
            now,
            budget,
            &replies,
            &drops,
            &mut tasks,
        );
        assert_eq!(drops.evicted.load(Ordering::Relaxed), 0);
        assert_eq!(drops.sessions.load(Ordering::Relaxed), 1);
        assert!(udp.flows.contains_key(&b_idle));
        assert!(!udp.flows.contains_key(&a_blocked));
        tasks.abort_all();
        while tasks.try_join_next().is_some() {}

        // Case 2: Heavy source_a has an unreplied flow of its own while the global
        // table is full and source_b has an evictable idle QUIC flow.
        // Only source_a's own unreplied flow is evicted (no double eviction).
        let mut udp = UdpTable::new(udp_table::DNS_RESERVE + 3, 2);
        let drops = Arc::new(Drops::default());
        let a_fresh = udp_flow(source_a, [203, 0, 113, 1], 8001);
        let a_unreplied = udp_flow(source_a, [203, 0, 113, 1], 8002);
        let (tx, _rx) = mpsc::channel(4);
        let g_fresh = udp.insert(a_fresh, false, t0, tx, |_| {
            tasks.spawn(std::future::pending())
        });
        udp.touch_reply(&a_fresh, g_fresh, now);
        let (tx, _rx) = mpsc::channel(4);
        udp.insert(a_unreplied, false, t0, tx, |_| {
            tasks.spawn(std::future::pending())
        });
        let (tx, _rx) = mpsc::channel(4);
        let g_b = udp.insert(b_idle, false, t0, tx, |_| {
            tasks.spawn(std::future::pending())
        });
        udp.touch_reply(&b_idle, g_b, t0);

        let a_new = udp_flow(source_a, [203, 0, 113, 1], 8004);
        let mut packets = VecDeque::new();
        packets.push_back(b"ok".to_vec());
        admit_routed_udp_session(
            &core,
            &device,
            &mut udp,
            &mut direct_udp,
            a_new,
            route_for([203, 0, 113, 1], 8004),
            packets,
            false,
            now,
            budget,
            &replies,
            &drops,
            &mut tasks,
        );
        assert_eq!(drops.evicted.load(Ordering::Relaxed), 1);
        assert_eq!(drops.sessions.load(Ordering::Relaxed), 0);
        assert!(!udp.flows.contains_key(&a_unreplied));
        assert!(udp.flows.contains_key(&b_idle));
        assert!(udp.flows.contains_key(&a_new));
        tasks.abort_all();
        while tasks.try_join_next().is_some() {}
    }

    struct KernelLoopbackPacketIo {
        to_core: mpsc::Sender<Vec<u8>>,
        from_client: Mutex<mpsc::Receiver<Vec<u8>>>,
        to_client: mpsc::Sender<Vec<u8>>,
        kernel_in: mpsc::Sender<Vec<u8>>,
        _bridge: tokio_util::task::AbortOnDropHandle<()>,
    }

    impl KernelLoopbackPacketIo {
        fn new() -> (Arc<Self>, Arc<Packets>) {
            let (to_core, from_client) = mpsc::channel::<Vec<u8>>(256);
            let (to_client, client_rx) = mpsc::channel::<Vec<u8>>(256);
            let (kernel_in, mut kernel_rx) = mpsc::channel::<Vec<u8>>(256);
            let kernel_to_core = to_core.clone();
            let bridge = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(async move {
                let started = Instant::now();
                let now = || NetInstant::from_millis(started.elapsed().as_millis() as i64);
                let (bridge_tx, mut bridge_rx) = mpsc::channel::<OutgoingPacket>(256);
                let mut device = PacketDevice {
                    incoming: VecDeque::new(),
                    outgoing: bridge_tx,
                    mtu: 1500,
                };
                let mut config = Config::new(HardwareAddress::Ip);
                config.random_seed = 456;
                let mut iface = Interface::new(config, &mut device, now());
                let v4: IpAddress = "198.18.0.1".parse().unwrap();
                let v6: IpAddress = "fdfe:dcba:9876::1".parse().unwrap();
                iface.update_ip_addrs(|addrs| {
                    addrs.push(IpCidr::new(v4, 30)).unwrap();
                    addrs.push(IpCidr::new(v6, 126)).unwrap();
                });
                iface.set_any_ip(true);
                let mut sockets = SocketSet::new(vec![]);
                struct BridgeFlow {
                    handle: SocketHandle,
                    to_os: Option<mpsc::Sender<Vec<u8>>>,
                    from_os: mpsc::Receiver<Vec<u8>>,
                    pending: Option<(Vec<u8>, usize)>,
                    eof: bool,
                }
                let mut flows: HashMap<(IpEndpoint, IpEndpoint), BridgeFlow> = HashMap::new();
                let mut tick = tokio::time::interval(Duration::from_millis(2));
                loop {
                    iface.poll(now(), &mut device, &mut sockets);
                    while let Ok(pkt) = bridge_rx.try_recv() {
                        let _ = kernel_to_core.try_send(pkt.bytes);
                    }
                    let mut remove = Vec::new();
                    for (key, flow) in &mut flows {
                        let socket = sockets.get_mut::<tcp::Socket>(flow.handle);
                        while socket.can_recv() {
                            let Some(tx) = &flow.to_os else { break };
                            let Ok(permit) = tx.try_reserve() else { break };
                            let _ = socket.recv(|bytes| {
                                let n = bytes.len().min(CHUNK);
                                permit.send(bytes[..n].to_vec());
                                (n, ())
                            });
                        }
                        if !socket.may_recv()
                            && !matches!(
                                socket.state(),
                                tcp::State::Listen | tcp::State::SynReceived
                            )
                        {
                            flow.to_os.take();
                        }
                        while socket.can_send() {
                            if flow.pending.is_none() && !flow.eof {
                                match flow.from_os.try_recv() {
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
                        if matches!(socket.state(), tcp::State::Closed) {
                            remove.push(*key);
                        }
                    }
                    for key in remove {
                        if let Some(flow) = flows.remove(&key) {
                            sockets.remove(flow.handle);
                        }
                    }
                    iface.poll(now(), &mut device, &mut sockets);
                    while let Ok(pkt) = bridge_rx.try_recv() {
                        let _ = kernel_to_core.try_send(pkt.bytes);
                    }
                    tokio::select! {
                        biased;
                        maybe = kernel_rx.recv() => {
                            let Some(pkt) = maybe else { break };
                            if let Some((flow, syn, _)) = sniff_packet(&pkt)
                                && flow.tcp
                                && syn
                                && !flows.contains_key(&(flow.source, flow.target))
                            {
                                let mut socket = tcp::Socket::new(
                                    tcp::SocketBuffer::new(vec![0; Budget::DESKTOP.tcp_buffer]),
                                    tcp::SocketBuffer::new(vec![0; Budget::DESKTOP.tcp_buffer]),
                                );
                                socket.set_nagle_enabled(false);
                                socket.listen(flow.target).unwrap();
                                let handle = sockets.add(socket);
                                let (to_os_tx, mut to_os_rx) = mpsc::channel::<Vec<u8>>(64);
                                let (from_os_tx, from_os_rx) = mpsc::channel::<Vec<u8>>(64);
                                let nat_port = flow.source.port;
                                let listener_port = flow.target.port;
                                let v6 = matches!(flow.target.addr, IpAddress::Ipv6(_));
                                tokio::spawn(async move {
                                    let sock = if v6 {
                                        let s = tokio::net::TcpSocket::new_v6().unwrap();
                                        let _ = s.set_reuseaddr(true);
                                        s.bind(SocketAddr::new("::1".parse().unwrap(), nat_port))
                                            .unwrap();
                                        s.connect(SocketAddr::new("::1".parse().unwrap(), listener_port)).await
                                    } else {
                                        let s = tokio::net::TcpSocket::new_v4().unwrap();
                                        let _ = s.set_reuseaddr(true);
                                        s.bind(SocketAddr::new("127.0.0.1".parse().unwrap(), nat_port))
                                            .unwrap();
                                        s.connect(SocketAddr::new("127.0.0.1".parse().unwrap(), listener_port)).await
                                    };
                                    let Ok(stream) = sock else { return };
                                    let (mut r, mut w) = stream.into_split();
                                    let write_task = tokio::spawn(async move {
                                        while let Some(chunk) = to_os_rx.recv().await {
                                            if w.write_all(&chunk).await.is_err() {
                                                break;
                                            }
                                        }
                                        let _ = w.shutdown().await;
                                    });
                                    let mut buf = vec![0u8; 8192];
                                    loop {
                                        match r.read(&mut buf).await {
                                            Ok(0) | Err(_) => break,
                                            Ok(n) => {
                                                if from_os_tx.send(buf[..n].to_vec()).await.is_err() {
                                                    break;
                                                }
                                            }
                                        }
                                    }
                                    drop(from_os_tx);
                                    let _ = write_task.await;
                                });
                                flows.insert(
                                    (flow.source, flow.target),
                                    BridgeFlow {
                                        handle,
                                        to_os: Some(to_os_tx),
                                        from_os: from_os_rx,
                                        pending: None,
                                        eof: false,
                                    },
                                );
                            }
                            device.incoming.push_back(pkt);
                        }
                        _ = tick.tick() => {}
                    }
                }
            }));
            let io = Arc::new(Self {
                to_core,
                from_client: Mutex::new(from_client),
                to_client,
                kernel_in,
                _bridge: bridge,
            });
            let client_io = Arc::new(Packets {
                receiver: Mutex::new(client_rx),
                sender: io.to_core.clone(),
            });
            (io, client_io)
        }

        fn is_kernel_nat_packet(pkt: &[u8]) -> bool {
            match IpVersion::of_packet(pkt) {
                Ok(IpVersion::Ipv4) => Ipv4Packet::new_checked(pkt).is_ok_and(|ip| {
                    ip.src_addr() == std::net::Ipv4Addr::new(198, 18, 0, 2)
                        && ip.dst_addr() == std::net::Ipv4Addr::new(198, 18, 0, 1)
                        && ip.next_header() == IpProtocol::Tcp
                }),
                Ok(IpVersion::Ipv6) => Ipv6Packet::new_checked(pkt).is_ok_and(|ip| {
                    ip.src_addr() == "fdfe:dcba:9876::2".parse::<std::net::Ipv6Addr>().unwrap()
                        && ip.dst_addr()
                            == "fdfe:dcba:9876::1".parse::<std::net::Ipv6Addr>().unwrap()
                        && ip.next_header() == IpProtocol::Tcp
                }),
                _ => false,
            }
        }
    }

    #[async_trait]
    impl PacketIo for KernelLoopbackPacketIo {
        async fn recv(&self, packet: &mut [u8]) -> Result<usize> {
            let bytes = self
                .from_client
                .lock()
                .await
                .recv()
                .await
                .ok_or_else(|| anyhow::anyhow!("client channel closed"))?;
            ensure!(bytes.len() <= packet.len(), "packet buffer too small");
            packet[..bytes.len()].copy_from_slice(&bytes);
            Ok(bytes.len())
        }
        async fn send(&self, packet: &[u8]) -> Result<()> {
            if Self::is_kernel_nat_packet(packet) {
                self.kernel_in.send(packet.to_vec()).await?;
            } else {
                self.to_client.send(packet.to_vec()).await?;
            }
            Ok(())
        }
        fn system_tun_addrs(&self) -> Option<clyntis_platform::SystemTunAddrs> {
            Some(clyntis_platform::SystemTunAddrs {
                local_v4: std::net::Ipv4Addr::new(198, 18, 0, 1),
                peer_v4: std::net::Ipv4Addr::new(198, 18, 0, 2),
                local_v6: "fdfe:dcba:9876::1".parse().unwrap(),
                peer_v6: "fdfe:dcba:9876::2".parse().unwrap(),
                tun_index: None,
                tun_name: None,
                bind_unspecified: true,
                verify_return_path: false,
                loopback_test: true,
            })
        }
    }

    #[tokio::test]
    async fn mixed_stack_tcp_udp_ipv4_ipv6_and_half_close() {
        tokio::time::timeout(Duration::from_secs(20), async {
            for host in ["127.0.0.1", "::1"] {
                for tcp in [true, false] {
                    let (device, host_io) = KernelLoopbackPacketIo::new();
                    let mut config = CoreConfig::default();
                    config.tun.enable = true;
                    config.tun.stack = "mixed".into();
                    let core = Core::new(config, Arc::new(clyntis_platform::DefaultHooks)).unwrap();
                    let running = core.start_with_packets(Some(device)).await.unwrap();
                    let payload: Vec<u8> = (0..if tcp { 131072 } else { 4000 })
                        .map(|n| (n % 251) as u8)
                        .collect();
                    let (target, oracle) = if tcp {
                        let listener = tokio::net::TcpListener::bind(SocketAddr::new(
                            host.parse().unwrap(),
                            0,
                        ))
                        .await
                        .unwrap();
                        let target = listener.local_addr().unwrap();
                        let n = payload.len();
                        (
                            target,
                            tokio::spawn(async move {
                                let (mut stream, _) = listener.accept().await.unwrap();
                                let mut bytes = vec![0; n];
                                stream.read_exact(&mut bytes).await.unwrap();
                                stream.write_all(&bytes).await.unwrap();
                                stream.shutdown().await.unwrap();
                                assert_eq!(
                                    stream.read_u8().await.unwrap_err().kind(),
                                    io::ErrorKind::UnexpectedEof
                                );
                            }),
                        )
                    } else {
                        let socket =
                            tokio::net::UdpSocket::bind(SocketAddr::new(host.parse().unwrap(), 0))
                                .await
                                .unwrap();
                        let target = socket.local_addr().unwrap();
                        let n = payload.len();
                        (
                            target,
                            tokio::spawn(async move {
                                let mut bytes = vec![0; n];
                                let (got, peer) = socket.recv_from(&mut bytes).await.unwrap();
                                assert_eq!(got, n);
                                socket.send_to(&bytes[..got], peer).await.unwrap();
                            }),
                        )
                    };
                    let got = client(host_io, target, payload.clone(), tcp).await;
                    assert_eq!(got, payload);
                    oracle.await.unwrap();
                    running.shutdown().await;
                }
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn mixed_stack_dns_tcp_hijack_answers_without_upstream() {
        tokio::time::timeout(Duration::from_secs(10), async {
            let (device, host_io) = KernelLoopbackPacketIo::new();
            let config = CoreConfig::parse(
                b"tun: {enable: true, stack: mixed}\ndns:\n  enable: false\n  enhanced-mode: fake-ip\n  nameserver: [127.0.0.1:1]\n",
            )
            .unwrap();
            let core = Core::new(config, Arc::new(clyntis_platform::DefaultHooks)).unwrap();
            let running = core.start_with_packets(Some(device)).await.unwrap();

            let mut message = hickory_proto::op::Message::new();
            message.set_id(0x4321);
            message.set_recursion_desired(true);
            message.add_query(hickory_proto::op::Query::query(
                hickory_proto::rr::Name::from_ascii("mixed-dns-tcp.example.").unwrap(),
                hickory_proto::rr::RecordType::A,
            ));
            let query = message.to_vec().unwrap();
            let mut framed = Vec::with_capacity(2 + query.len());
            framed.extend_from_slice(&(query.len() as u16).to_be_bytes());
            framed.extend_from_slice(&query);

            let response = client_stream(
                host_io,
                "198.18.0.1:53".parse().unwrap(),
                framed.clone(),
                true,
                framed.len() + 16,
                None,
            )
            .await;
            let len = u16::from_be_bytes([response[0], response[1]]) as usize;
            let dns_msg =
                hickory_proto::op::Message::from_vec(&response[2..2 + len]).unwrap();
            assert_eq!(dns_msg.id(), 0x4321);
            assert!(!dns_msg.answers().is_empty());
            running.shutdown().await;
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn gvisor_stack_selection_bypasses_system_nat_even_with_system_addrs() {
        tokio::time::timeout(Duration::from_secs(10), async {
            let (device, host_io) = KernelLoopbackPacketIo::new();
            let mut config = CoreConfig::default();
            config.tun.enable = true;
            config.tun.stack = "gvisor".into();
            let core = Core::new(config, Arc::new(clyntis_platform::DefaultHooks)).unwrap();
            let running = core.start_with_packets(Some(device)).await.unwrap();

            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let target = listener.local_addr().unwrap();
            let oracle = tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut buf = [0u8; 5];
                stream.read_exact(&mut buf).await.unwrap();
                stream.write_all(&buf).await.unwrap();
            });
            let got = client(host_io, target, b"hello".to_vec(), true).await;
            assert_eq!(got, b"hello");
            oracle.await.unwrap();
            running.shutdown().await;
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn mixed_mode_handles_icmp_echo_and_tcp_without_initializing_smoltcp() {
        tokio::time::timeout(Duration::from_secs(10), async {
            let (device, host_io) = KernelLoopbackPacketIo::new();
            let mut config = CoreConfig::default();
            config.tun.enable = true;
            config.tun.stack = "mixed".into();
            config.ipv6 = true;
            let core = Core::new(config, Arc::new(clyntis_platform::DefaultHooks)).unwrap();
            let running = core.start_with_packets(Some(device)).await.unwrap();

            // 1. IPv4 ICMP Echo Request -> native Echo Reply
            let mut echo4 = vec![0u8; 32];
            write_ipv4_header(&mut echo4[..20], [198, 18, 0, 2], [1, 1, 1, 1], 1, 12);
            echo4[20] = 8;
            echo4[24..28].copy_from_slice(&[0x12, 0x34, 0x00, 0x01]);
            echo4[28..32].copy_from_slice(b"ping");
            let sum4 = checksum(&echo4[20..], 0);
            echo4[22..24].copy_from_slice(&sum4.to_be_bytes());
            host_io.send(&echo4).await.unwrap();
            let mut reply4 = vec![0u8; 128];
            let n4 = host_io.recv(&mut reply4).await.unwrap();
            reply4.truncate(n4);
            assert_eq!(&reply4[12..16], &[1, 1, 1, 1]);
            assert_eq!(&reply4[16..20], &[198, 18, 0, 2]);
            assert_eq!(reply4[20], 0);
            assert_eq!(&reply4[28..], b"ping");

            // 2. IPv6 ICMPv6 Echo Request -> native Echo Reply
            let src6: std::net::Ipv6Addr = "fdfe:dcba:9876::2".parse().unwrap();
            let dst6: std::net::Ipv6Addr = "2001:4860:4860::8888".parse().unwrap();
            let mut echo6 = vec![0u8; 52];
            write_ipv6_header(&mut echo6[..40], src6.octets(), dst6.octets(), 58, 12);
            echo6[40] = 128;
            echo6[44..48].copy_from_slice(&[0xaa, 0xbb, 0x00, 0x02]);
            echo6[48..52].copy_from_slice(b"v6ok");
            let pseudo6 = partial_sum(&src6.octets()) + partial_sum(&dst6.octets()) + 12u32 + 58u32;
            let sum6 = checksum(&echo6[40..], pseudo6);
            echo6[42..44].copy_from_slice(&sum6.to_be_bytes());
            host_io.send(&echo6).await.unwrap();
            let mut reply6 = vec![0u8; 128];
            let n6 = host_io.recv(&mut reply6).await.unwrap();
            reply6.truncate(n6);
            assert_eq!(&reply6[8..24], &dst6.octets());
            assert_eq!(&reply6[24..40], &src6.octets());
            assert_eq!(reply6[40], 129);
            assert_eq!(&reply6[48..], b"v6ok");

            // 3. Native TCP loopback flow
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let target = listener.local_addr().unwrap();
            let oracle = tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut buf = [0u8; 7];
                stream.read_exact(&mut buf).await.unwrap();
                stream.write_all(&buf).await.unwrap();
            });
            let got = client(host_io, target, b"no-smol".to_vec(), true).await;
            assert_eq!(got, b"no-smol");
            oracle.await.unwrap();

            assert!(
                !core.tun_smoltcp_initialized.load(Ordering::Relaxed),
                "smoltcp must remain uninitialized in pure mixed mode"
            );
            assert!(
                core.tun_native_tcp_accepted.load(Ordering::Relaxed) >= 1,
                "native TCP should have handled the connection"
            );
            running.shutdown().await;
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn cancelled_smoltcp_tcp_session_emits_rst_and_not_error() {
        tokio::time::timeout(Duration::from_secs(10), async {
            let (device, host_io) = pair();
            let mut config = CoreConfig::default();
            config.tun.enable = true;
            config.tun.stack = "gvisor".into();
            let core = Core::new(config, Arc::new(clyntis_platform::DefaultHooks)).unwrap();
            let running = core.start_with_packets(Some(device)).await.unwrap();

            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let target = listener.local_addr().unwrap();
            let _oracle = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.unwrap();
                stream.write_all(b"hello").await.unwrap();
                std::future::pending::<()>().await;
            }));

            let started = Instant::now();
            let now = || NetInstant::from_millis(started.elapsed().as_millis() as i64);
            let (outgoing, mut output) = mpsc::channel(256);
            let mut smol_dev = PacketDevice {
                incoming: VecDeque::new(),
                outgoing,
                mtu: 1500,
            };
            let mut iface_cfg = Config::new(HardwareAddress::Ip);
            iface_cfg.random_seed = 456;
            let mut iface = Interface::new(iface_cfg, &mut smol_dev, now());
            let source: IpAddress = "10.0.0.2".parse().unwrap();
            iface.update_ip_addrs(|addresses| {
                addresses.push(IpCidr::new(source, 0)).unwrap();
            });
            let remote = IpEndpoint::new(target.ip().into(), target.port());
            let local = IpEndpoint::new(source, 54322);
            let mut sockets = SocketSet::new(vec![]);
            let mut socket = tcp::Socket::new(
                tcp::SocketBuffer::new(vec![0; Budget::DESKTOP.tcp_buffer]),
                tcp::SocketBuffer::new(vec![0; Budget::DESKTOP.tcp_buffer]),
            );
            socket.connect(iface.context(), remote, local).unwrap();
            let handle = sockets.add(socket);

            let mut buf = vec![0u8; 65535];
            let mut received = Vec::new();
            let mut cancelled = false;
            let mut saw_rst = false;
            let mut tick = tokio::time::interval(Duration::from_millis(2));
            loop {
                iface.poll(now(), &mut smol_dev, &mut sockets);
                let sock = sockets.get_mut::<tcp::Socket>(handle);
                while sock.can_recv() {
                    sock.recv(|bytes| {
                        received.extend_from_slice(bytes);
                        (bytes.len(), ())
                    })
                    .unwrap();
                }
                if !cancelled && received == b"hello" {
                    assert_eq!(core.close_connections(), 1);
                    cancelled = true;
                }
                if cancelled && saw_rst {
                    break;
                }
                assert!(
                    started.elapsed() < Duration::from_secs(5),
                    "timed out waiting for smoltcp RST (received={received:?}, cancelled={cancelled}, state={:?})",
                    sock.state()
                );
                iface.poll(now(), &mut smol_dev, &mut sockets);
                while let Ok(pkt) = output.try_recv() {
                    host_io.send(&pkt.bytes).await.unwrap();
                }
                tokio::select! {
                    n = host_io.recv(&mut buf) => {
                        let n = n.unwrap();
                        let raw = &buf[..n];
                        if raw.len() >= 40 && (raw[0] >> 4) == 4 && raw[9] == 6 {
                            let ihl = ((raw[0] & 0x0f) as usize) * 4;
                            if raw.len() >= ihl + 14 && (raw[ihl + 13] & 0x04) != 0 {
                                saw_rst = true;
                            }
                        }
                        smol_dev.incoming.push_back(raw.to_vec());
                    }
                    _ = tick.tick() => {}
                }
            }
            assert!(saw_rst);
            running.shutdown().await;
        })
        .await
        .unwrap();
    }
}
