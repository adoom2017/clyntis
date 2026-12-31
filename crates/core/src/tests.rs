use super::*;
use tokio::io::AsyncReadExt;
use tower::ServiceExt;

async fn reserve_dns_test_port() -> (tokio::net::TcpListener, tokio::net::UdpSocket) {
    // Windows can reserve a UDP port independently of the TCP port selected by
    // bind(:0). Verify both transports before testing DNS startup/TCP conflicts.
    for _ in 0..32 {
        let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = tcp.local_addr().unwrap();
        match tokio::net::UdpSocket::bind(address).await {
            Ok(udp) => return (tcp, udp),
            Err(error) => assert!(
                matches!(
                    error.kind(),
                    std::io::ErrorKind::AddrInUse | std::io::ErrorKind::PermissionDenied
                ),
                "cannot reserve DNS test port {address}: {error}"
            ),
        }
    }
    panic!("cannot reserve a DNS test port for both TCP and UDP");
}

#[tokio::test]
async fn additional_system_dns_listener_answers_local_queries() {
    let (reservation, udp_reservation) = reserve_dns_test_port().await;
    let address = reservation.local_addr().unwrap();
    drop((reservation, udp_reservation));
    let mut config = Config::default();
    config.dns.enable = true;
    config.dns.listen = "127.0.0.1:0".into();
    config.dns.enhanced_mode = "fake-ip".into();
    let core = Core::new(config, Arc::new(clyntis_platform::DefaultHooks)).unwrap();
    let mut running = core
        .start_with_packets_and_system_dns(None, Some(address))
        .await
        .unwrap();
    let mut query = hickory_proto::op::Message::new();
    query.set_id(79).add_query(hickory_proto::op::Query::query(
        hickory_proto::rr::Name::from_ascii("system-dns.test").unwrap(),
        hickory_proto::rr::RecordType::A,
    ));
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    socket
        .send_to(&query.to_vec().unwrap(), address)
        .await
        .unwrap();
    let mut buffer = [0u8; 4096];
    let (size, _) = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        socket.recv_from(&mut buffer),
    )
    .await
    .unwrap()
    .unwrap();
    let answer = hickory_proto::op::Message::from_vec(&buffer[..size]).unwrap();
    assert_eq!(answer.id(), 79);
    assert_eq!(answer.answers().len(), 1);
    let (reservation, udp_reservation) = reserve_dns_test_port().await;
    let replacement = reservation.local_addr().unwrap();
    drop((reservation, udp_reservation));
    running.rebind_system_dns(replacement).await.unwrap();
    socket
        .send_to(&query.to_vec().unwrap(), replacement)
        .await
        .unwrap();
    let (size, _) = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        socket.recv_from(&mut buffer),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(
        hickory_proto::op::Message::from_vec(&buffer[..size])
            .unwrap()
            .id(),
        79
    );
    assert!(tokio::net::TcpListener::bind(address).await.is_ok());
    assert!(tokio::net::UdpSocket::bind(address).await.is_ok());
    running.shutdown().await;
}

#[tokio::test]
async fn listener_conflicts_identify_service_transport_and_address() {
    for label in [
        "HTTP proxy",
        "SOCKS proxy",
        "mixed HTTP/SOCKS proxy",
        "DNS",
        "controller",
    ] {
        let (blocker, udp_reservation) = reserve_dns_test_port().await;
        let address = blocker.local_addr().unwrap();
        drop(udp_reservation);
        let mut config = Config::default();
        match label {
            "HTTP proxy" => config.port = address.port(),
            "SOCKS proxy" => config.socks_port = address.port(),
            "mixed HTTP/SOCKS proxy" => config.mixed_port = address.port(),
            "DNS" => {
                config.dns.enable = true;
                config.dns.listen = address.to_string();
            }
            "controller" => config.external_controller = Some(address.to_string()),
            _ => unreachable!(),
        }
        let core = Core::new(config, Arc::new(clyntis_platform::DefaultHooks)).unwrap();
        let error = match core.start().await {
            Err(error) => error,
            Ok(_) => panic!("occupied TCP listener unexpectedly started"),
        };
        assert!(
            error
                .to_string()
                .contains(&format!("cannot bind {label} TCP listener at {address}")),
            "{label}: {error:#}"
        );
        assert!(error.downcast_ref::<std::io::Error>().is_some());
        assert!(core.stop.is_cancelled());
        if label == "DNS" {
            // A failure of DNS TCP must release the UDP listener already opened.
            assert!(tokio::net::UdpSocket::bind(address).await.is_ok());
        }
    }
    let blocker = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = blocker.local_addr().unwrap();
    let mut config = Config::default();
    config.dns.enable = true;
    config.dns.listen = address.to_string();
    let core = Core::new(config, Arc::new(clyntis_platform::DefaultHooks)).unwrap();
    let error = match core.start().await {
        Err(error) => error,
        Ok(_) => panic!("occupied UDP listener unexpectedly started"),
    };
    assert!(
        error
            .to_string()
            .contains(&format!("cannot bind DNS UDP listener at {address}"))
    );
    assert!(error.downcast_ref::<std::io::Error>().is_some());
}

async fn api_call(
    core: Arc<Core>,
    method: &str,
    path: &str,
    body: &str,
    secret: bool,
) -> (u16, serde_json::Value) {
    let mut request = http::Request::builder()
        .method(method)
        .uri(path)
        .header("content-type", "application/json");
    if secret {
        request = request.header("authorization", format!("Bearer {}", core.config.secret));
    }
    let response = api::router(core)
        .oneshot(
            request
                .body(axum::body::Body::from(body.to_owned()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status().as_u16();
    let body = axum::body::to_bytes(response.into_body(), 65536)
        .await
        .unwrap();
    (status, serde_json::from_slice(&body).unwrap())
}

#[tokio::test]
async fn controller_policy_updates_are_atomic_and_redacted() {
    let config = Config::parse(b"secret: api-secret\nauthentication: ['user:password']\nproxy-groups:\n- name: choose\n  type: select\n  proxies: [DIRECT, REJECT]\nrules: ['MATCH,DIRECT']\n").unwrap();
    let core = Core::new(config, Arc::new(clyntis_platform::DefaultHooks)).unwrap();
    assert_eq!(
        api_call(core.clone(), "GET", "/configs", "", false).await.0,
        401
    );
    assert_eq!(
        api_call(
            core.clone(),
            "PATCH",
            "/configs",
            r#"{"mode":"direct","rules":["MATCH,missing"]}"#,
            true
        )
        .await
        .0,
        400
    );
    assert_eq!(core.configuration()["mode"], "rule");
    assert_eq!(
        api_call(
            core.clone(),
            "PATCH",
            "/configs",
            r#"{"rules":["MATCH,REJECT"]}"#,
            true
        )
        .await
        .0,
        200
    );
    assert_eq!(
        api_call(
            core.clone(),
            "PATCH",
            "/configs",
            r#"{"mode":"direct"}"#,
            true
        )
        .await
        .0,
        200
    );
    let (_, config) = api_call(core.clone(), "GET", "/configs", "", true).await;
    assert_eq!(config["mode"], "direct");
    assert_eq!(config["rules"], serde_json::json!(["MATCH,REJECT"]));
    assert!(config.get("authentication").is_none());
    assert!(config.get("secret").is_none());
    assert_eq!(
        api_call(
            core.clone(),
            "PUT",
            "/proxies/choose",
            r#"{"name":"REJECT"}"#,
            true
        )
        .await
        .0,
        200
    );
    assert_eq!(
        api_call(core, "GET", "/proxies/choose", "", true).await.1["now"],
        "REJECT"
    );
}

#[tokio::test]
async fn live_tcp_counters_close_and_abort_release_registry() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let core = Core::new(Config::default(), Arc::new(clyntis_platform::DefaultHooks)).unwrap();
        for abort in [false, true] {
            let (mut client, inbound) = tokio::io::duplex(1024);
            let (outbound, mut peer) = tokio::io::duplex(1024);
            let owner = core.clone();
            let relay = tokio::spawn(async move {
                owner
                    .relay(
                        Box::new(inbound),
                        Target::new("example.test", 443).unwrap(),
                        Box::new(outbound),
                        "DIRECT".into(),
                    )
                    .await
            });
            client.write_all(b"request").await.unwrap();
            let mut bytes = [0; 7];
            peer.read_exact(&mut bytes).await.unwrap();
            peer.write_all(b"reply").await.unwrap();
            client.read_exact(&mut bytes[..5]).await.unwrap();
            let info = core.connections();
            assert_eq!(info.len(), 1);
            assert_eq!((info[0].upload, info[0].download), (7, 5));
            if abort {
                relay.abort();
                assert!(relay.await.unwrap_err().is_cancelled());
            } else {
                assert_eq!(
                    api_call(
                        core.clone(),
                        "DELETE",
                        &format!("/connections/{}", info[0].id),
                        "",
                        false
                    )
                    .await
                    .0,
                    200
                );
                relay.await.unwrap().unwrap();
                assert_eq!(client.read(&mut bytes).await.unwrap(), 0);
            }
            assert!(core.connections().is_empty());
        }
        assert_eq!(core.upload.load(std::sync::atomic::Ordering::Relaxed), 14);
        assert_eq!(core.download.load(std::sync::atomic::Ordering::Relaxed), 10);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn udp_counters_close_and_core_cancellation_cover_dns_routing() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dns = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut config = Config::default();
        config.dns.nameserver = vec![dns.local_addr().unwrap().to_string()];
        config.dns.ipv6 = false;
        config.rules = vec!["IP-CIDR,192.0.2.0/24,REJECT".into(), "MATCH,DIRECT".into()];
        let core = Core::new(config, Arc::new(clyntis_platform::DefaultHooks)).unwrap();
        let target = Target::parse(&udp.local_addr().unwrap().to_string()).unwrap();
        let session = core.datagram(&target).await.unwrap();
        session.send(&target, b"ping").await.unwrap();
        let mut packet = [0; 1024];
        let (_, addr) = udp.recv_from(&mut packet).await.unwrap();
        udp.send_to(b"pong", addr).await.unwrap();
        assert_eq!(session.recv().await.unwrap().1, b"pong");
        let info = core.connections();
        assert_eq!((info[0].upload, info[0].download), (4, 4));
        api_call(core.clone(), "DELETE", "/connections", "", false).await;
        assert!(session.send(&target, b"closed").await.is_err());
        assert!(session.recv().await.is_err());
        drop(session);
        assert!(core.connections().is_empty());
        let owner = core.clone();
        let dial = tokio::spawn(async move {
            owner
                .dial(&Target::new("pending.test", 80).unwrap(), None)
                .await
        });
        dns.recv_from(&mut packet).await.unwrap();
        core.stop.cancel();
        assert!(
            tokio::time::timeout(Duration::from_millis(200), dial)
                .await
                .unwrap()
                .unwrap()
                .is_err()
        );
        assert!(core.datagram(&target).await.is_err());
    })
    .await
    .unwrap();
}

/// A UDP DNS server answering every A query with 192.0.2.7, after ignoring
/// the first `drop` datagrams it receives.
async fn dns_server(drop: usize) -> SocketAddr {
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buffer = [0; 1500];
        let mut seen = 0;
        loop {
            let Ok((n, peer)) = socket.recv_from(&mut buffer).await else {
                return;
            };
            seen += 1;
            if seen <= drop {
                continue;
            }
            let request = hickory_proto::op::Message::from_vec(&buffer[..n]).unwrap();
            let mut response = hickory_proto::op::Message::new();
            response
                .set_id(request.id())
                .set_message_type(hickory_proto::op::MessageType::Response)
                .set_recursion_desired(true)
                .set_recursion_available(true)
                .add_query(request.queries()[0].clone());
            if request.queries()[0].query_type() == hickory_proto::rr::RecordType::A {
                response.add_answer(hickory_proto::rr::Record::from_rdata(
                    request.queries()[0].name().clone(),
                    60,
                    hickory_proto::rr::RData::A(hickory_proto::rr::rdata::A(
                        std::net::Ipv4Addr::new(192, 0, 2, 7),
                    )),
                ));
            }
            let _ = socket.send_to(&response.to_vec().unwrap(), peer).await;
        }
    });
    addr
}

#[tokio::test]
async fn dns_upstreams_race_and_lost_queries_are_resent() {
    // A silent upstream listed first no longer delays the answer.
    let silent = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut config = Config::default();
    config.dns.nameserver = vec![
        silent.local_addr().unwrap().to_string(),
        dns_server(0).await.to_string(),
    ];
    config.dns.ipv6 = false;
    let core = Core::new(config, Arc::new(clyntis_platform::DefaultHooks)).unwrap();
    let started = std::time::Instant::now();
    let addresses = core.resolver.lookup("race.test", 80).await.unwrap();
    assert_eq!(addresses[0].ip().to_string(), "192.0.2.7");
    assert!(
        started.elapsed() < Duration::from_millis(500),
        "{:?}",
        started.elapsed()
    );

    // One lost datagram costs a resend after a second, not the full timeout.
    let mut config = Config::default();
    config.dns.nameserver = vec![dns_server(1).await.to_string()];
    config.dns.ipv6 = false;
    let core = Core::new(config, Arc::new(clyntis_platform::DefaultHooks)).unwrap();
    let started = std::time::Instant::now();
    let addresses = core.resolver.lookup("resend.test", 80).await.unwrap();
    assert_eq!(addresses[0].ip().to_string(), "192.0.2.7");
    let elapsed = started.elapsed();
    assert!(
        elapsed >= Duration::from_millis(900) && elapsed < Duration::from_millis(2500),
        "{elapsed:?}"
    );
    drop(silent);
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn configuration(server: SocketAddr, xudp: bool) -> Config {
    Config::parse(format!("proxies:\n- name: vless\n  type: vless\n  server: {}\n  port: {}\n  uuid: 11223344-5566-7788-99aa-bbccddeeff00\n  xudp: {xudp}\nrules: ['MATCH,vless']\n", server.ip(), server.port()).as_bytes()).unwrap()
}

async fn read_http_header(stream: &mut tokio::net::TcpStream) -> Vec<u8> {
    let mut bytes = vec![];
    while !bytes.ends_with(b"\r\n\r\n") {
        assert!(bytes.len() < 32768);
        bytes.push(stream.read_u8().await.unwrap());
    }
    bytes
}

#[tokio::test]
async fn ipv6_http_forwarding_and_probe_preserve_authority() {
    tokio::time::timeout(Duration::from_secs(10), async {
        let origin = tokio::net::TcpListener::bind("[::1]:0").await.unwrap();
        let address = origin.local_addr().unwrap();
        let oracle = tokio::spawn(async move {
            for path in ["/inspect?q=1", "/probe"] {
                let (mut stream, _) = origin.accept().await.unwrap();
                let request = String::from_utf8(read_http_header(&mut stream).await).unwrap();
                assert!(request.starts_with(&format!("GET {path} HTTP/1.1\r\n")));
                assert!(request.contains(&format!("\r\nHost: {address}\r\n")));
                assert!(!request.to_lowercase().contains("proxy-authorization"));
                stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok").await.unwrap();
            }
        });
        let port = free_port();
        let config = Config {
            ipv6: true,
            mixed_port: port,
            ..Config::default()
        };
        let core = Core::new(config, Arc::new(clyntis_platform::DefaultHooks)).unwrap();
        let running = core.start().await.unwrap();
        let mut client = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        client.write_all(format!("GET http://{address}/inspect?q=1 HTTP/1.1\r\nProxy-Authorization: Basic ignored\r\nConnection: close\r\n\r\n").as_bytes()).await.unwrap();
        let mut response = vec![];
        client.read_to_end(&mut response).await.unwrap();
        assert!(response.starts_with(b"HTTP/1.1 200 OK"));
        assert!(response.ends_with(b"\r\n\r\nok"));
        core.probe("DIRECT", &format!("http://{address}/probe"), Duration::from_secs(3)).await.unwrap();
        oracle.await.unwrap();
        running.shutdown().await;
    }).await.unwrap();
}

#[tokio::test]
async fn mixed_socks_and_http_connect_use_vless_and_restore_fake_ip() {
    tokio::time::timeout(Duration::from_secs(10), async {
        for socks in [false, true] {
            let oracle = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let mut config = configuration(oracle.local_addr().unwrap(), false);
            config.mixed_port = free_port();
            let port = config.mixed_port;
            let core = Core::new(config, Arc::new(clyntis_platform::DefaultHooks)).unwrap();
            let name = hickory_proto::rr::Name::from_ascii("example.test").unwrap();
            let mut query = hickory_proto::op::Message::new();
            query.add_query(hickory_proto::op::Query::query(
                name,
                hickory_proto::rr::RecordType::A,
            ));
            let answer = core
                .resolver
                .answer(&query.to_vec().unwrap())
                .await
                .unwrap();
            let answer = hickory_proto::op::Message::from_vec(&answer).unwrap();
            let hickory_proto::rr::RData::A(fake) = answer.answers()[0].data() else {
                panic!("expected A")
            };
            let fake = fake.0;
            let task = tokio::spawn(async move {
                let (mut server, _) = oracle.accept().await.unwrap();
                let mut request = [0; 19];
                server.read_exact(&mut request).await.unwrap();
                assert_eq!(request[0], 0);
                assert_eq!(&request[17..], &[0, 1]);
                assert_eq!(server.read_u16().await.unwrap(), 443);
                assert_eq!(server.read_u8().await.unwrap(), 2);
                let n = server.read_u8().await.unwrap();
                let mut host = vec![0; n as usize];
                server.read_exact(&mut host).await.unwrap();
                assert_eq!(host, b"example.test");
                let mut payload = [0; 4];
                server.read_exact(&mut payload).await.unwrap();
                assert_eq!(&payload, b"ping");
                server.write_all(b"\x00\x00pong").await.unwrap();
            });
            let running = core.start().await.unwrap();
            let mut client = tokio::net::TcpStream::connect(("127.0.0.1", port))
                .await
                .unwrap();
            if socks {
                client.write_all(&[5, 1, 0]).await.unwrap();
                let mut reply = [0; 2];
                client.read_exact(&mut reply).await.unwrap();
                assert_eq!(reply, [5, 0]);
                let mut request = vec![5, 1, 0, 1];
                request.extend(fake.octets());
                request.extend(443u16.to_be_bytes());
                client.write_all(&request).await.unwrap();
                let mut reply = [0; 10];
                client.read_exact(&mut reply).await.unwrap();
                assert_eq!(reply[1], 0);
            } else {
                client
                    .write_all(
                        format!("CONNECT {fake}:443 HTTP/1.1\r\nHost: {fake}:443\r\n\r\n")
                            .as_bytes(),
                    )
                    .await
                    .unwrap();
                assert!(
                    read_http_header(&mut client)
                        .await
                        .starts_with(b"HTTP/1.1 200")
                );
            }
            client.write_all(b"ping").await.unwrap();
            let mut reply = [0; 4];
            client.read_exact(&mut reply).await.unwrap();
            assert_eq!(&reply, b"pong");
            drop(client);
            task.await.unwrap();
            running.shutdown().await;
            assert!(
                tokio::net::TcpStream::connect(("127.0.0.1", port))
                    .await
                    .is_err()
            );
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn core_selects_udp_or_xudp_from_configuration() {
    tokio::time::timeout(Duration::from_secs(10), async {
        for xudp in [false, true] {
            let oracle = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let core = Core::new(
                configuration(oracle.local_addr().unwrap(), xudp),
                Arc::new(clyntis_platform::DefaultHooks),
            )
            .unwrap();
            let task = tokio::spawn(async move {
                let (mut stream, _) = oracle.accept().await.unwrap();
                let mut request = [0; 19];
                stream.read_exact(&mut request).await.unwrap();
                assert_eq!(&request[17..], &[0, if xudp { 3 } else { 2 }]);
                if xudp {
                    assert_eq!(stream.read_u16().await.unwrap(), 12);
                    let mut metadata = [0; 12];
                    stream.read_exact(&mut metadata).await.unwrap();
                    assert_eq!(metadata, [0, 1, 1, 1, 2, 0, 53, 1, 1, 2, 3, 4]);
                } else {
                    let mut target = [0; 7];
                    stream.read_exact(&mut target).await.unwrap();
                    assert_eq!(target, [0, 53, 1, 1, 2, 3, 4]);
                }
                assert_eq!(stream.read_u16().await.unwrap(), 4);
                let mut data = [0; 4];
                stream.read_exact(&mut data).await.unwrap();
                assert_eq!(&data, b"ping");
                stream.write_all(&[0, 0]).await.unwrap();
                if xudp {
                    stream.write_all(&[0, 4, 0, 1, 2, 1]).await.unwrap();
                }
                stream.write_all(b"\x00\x04pong").await.unwrap();
            });
            let target = Target::new("1.2.3.4", 53).unwrap();
            let session = core.datagram(&target).await.unwrap();
            session.send(&target, b"ping").await.unwrap();
            assert_eq!(session.recv().await.unwrap(), (target, b"pong".to_vec()));
            task.await.unwrap();
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn xudp_pools_flows_and_reuses_source_global_id() {
    tokio::time::timeout(Duration::from_secs(10), async {
        let oracle = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let core = Core::new(
            configuration(oracle.local_addr().unwrap(), true),
            Arc::new(clyntis_platform::DefaultHooks),
        )
        .unwrap();
        let task = tokio::spawn(async move {
            let (mut stream, _) = oracle.accept().await.unwrap();
            let mut request = [0; 19];
            stream.read_exact(&mut request).await.unwrap();
            assert_eq!(&request[17..], &[0, 3]);
            let mut frames = Vec::new();
            for _ in 0..2 {
                let length = stream.read_u16().await.unwrap() as usize;
                let mut metadata = vec![0; length];
                stream.read_exact(&mut metadata).await.unwrap();
                let payload_length = stream.read_u16().await.unwrap() as usize;
                let mut payload = vec![0; payload_length];
                stream.read_exact(&mut payload).await.unwrap();
                assert_eq!(metadata[2], 1);
                assert_eq!(metadata.len(), 20);
                frames.push((
                    u16::from_be_bytes([metadata[0], metadata[1]]),
                    metadata[12..20].to_vec(),
                    metadata[5..12].to_vec(),
                    payload,
                ));
            }
            assert_ne!(frames[0].0, frames[1].0);
            assert_eq!(frames[0].1, frames[1].1);
            assert_ne!(frames[0].1, [0; 8]);
            stream.write_all(&[0, 0]).await.unwrap();
            for (id, _, address, payload) in frames.into_iter().rev() {
                stream.write_u16(12).await.unwrap();
                stream.write_u16(id).await.unwrap();
                stream.write_all(&[2, 1, 2]).await.unwrap();
                stream.write_all(&address).await.unwrap();
                stream.write_u16(payload.len() as u16).await.unwrap();
                stream.write_all(&payload).await.unwrap();
            }
            assert!(
                tokio::time::timeout(Duration::from_millis(50), oracle.accept())
                    .await
                    .is_err(),
                "XUDP flows opened more than one physical connection"
            );
        });
        let first_target = Target::new("1.1.1.1", 53).unwrap();
        let second_target = Target::new("2.2.2.2", 443).unwrap();
        let first = core
            .datagram_for_source(&first_target, "socks:127.0.0.1:12345")
            .await
            .unwrap();
        let second = core
            .datagram_for_source(&second_target, "socks:127.0.0.1:12345")
            .await
            .unwrap();
        first.send(&first_target, b"first").await.unwrap();
        second.send(&second_target, b"second").await.unwrap();
        assert_eq!(
            first.recv().await.unwrap(),
            (first_target, b"first".to_vec())
        );
        assert_eq!(
            second.recv().await.unwrap(),
            (second_target, b"second".to_vec())
        );
        task.await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn socks_udp_reconnects_after_outbound_closes() {
    tokio::time::timeout(Duration::from_secs(10), async {
        for xudp in [false, true] {
            let oracle = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let mut config = configuration(oracle.local_addr().unwrap(), xudp);
            config.socks_port = free_port();
            let port = config.socks_port;
            let core = Core::new(config, Arc::new(clyntis_platform::DefaultHooks)).unwrap();
            let running = core.start().await.unwrap();
            let task = tokio::spawn(async move {
                for round in 0..3u8 {
                    let (mut stream, _) = oracle.accept().await.unwrap();
                    let mut header = vec![0; if xudp { 19 } else { 26 }];
                    stream.read_exact(&mut header).await.unwrap();
                    assert_eq!(header[18], if xudp { 3 } else { 2 });
                    let mut session_id = [0u8; 2];
                    if xudp {
                        let length = stream.read_u16().await.unwrap();
                        let mut metadata = vec![0; length as usize];
                        stream.read_exact(&mut metadata).await.unwrap();
                        assert_eq!(metadata[2], 1);
                        session_id = [metadata[0], metadata[1]];
                        assert_ne!(session_id, [0, 0]);
                    }
                    assert_eq!(stream.read_u16().await.unwrap(), 1);
                    assert_eq!(stream.read_u8().await.unwrap(), round);
                    stream.write_all(&[0, 0]).await.unwrap();
                    if xudp {
                        stream
                            .write_all(&[0, 4, session_id[0], session_id[1], 2, 1])
                            .await
                            .unwrap();
                    }
                    stream.write_all(&[0, 1, round]).await.unwrap();
                    stream.shutdown().await.unwrap();
                }
            });
            let mut control = tokio::net::TcpStream::connect(("127.0.0.1", port))
                .await
                .unwrap();
            control.write_all(&[5, 1, 0]).await.unwrap();
            let mut method = [0; 2];
            control.read_exact(&mut method).await.unwrap();
            assert_eq!(method, [5, 0]);
            control
                .write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0])
                .await
                .unwrap();
            let mut reply = [0; 10];
            control.read_exact(&mut reply).await.unwrap();
            assert_eq!(&reply[..4], &[5, 0, 0, 1]);
            let relay = SocketAddr::from((
                [reply[4], reply[5], reply[6], reply[7]],
                u16::from_be_bytes([reply[8], reply[9]]),
            ));
            let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            for round in 0..3u8 {
                let packet = [0, 0, 0, 1, 1, 2, 3, 4, 0, 53, round];
                loop {
                    socket.send_to(&packet, relay).await.unwrap();
                    let mut reply = [0; 128];
                    if let Ok(Ok((n, source))) = tokio::time::timeout(
                        Duration::from_millis(100),
                        socket.recv_from(&mut reply),
                    )
                    .await
                    {
                        assert_eq!(source, relay);
                        assert_eq!(&reply[..n], &packet);
                        break;
                    }
                }
            }
            task.await.unwrap();
            drop(control);
            running.shutdown().await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test(start_paused = true)]
async fn tcp_relay_survives_six_minutes_without_application_data() {
    let core = Core::new(Config::default(), Arc::new(clyntis_platform::DefaultHooks)).unwrap();
    let (mut client, inbound) = tokio::io::duplex(1024);
    let (outbound, mut peer) = tokio::io::duplex(1024);
    let owner = core.clone();
    let relay = tokio::spawn(async move {
        owner
            .relay(
                Box::new(inbound),
                Target::new("sse.test", 443).unwrap(),
                Box::new(outbound),
                "DIRECT".into(),
            )
            .await
    });
    client.write_all(b"request").await.unwrap();
    peer.read_exact(&mut [0; 7]).await.unwrap();
    tokio::time::advance(Duration::from_secs(360)).await;
    tokio::task::yield_now().await;
    assert!(
        !relay.is_finished(),
        "idle SSE connection was forcibly closed"
    );
    peer.write_all(b"data: resumed\n\n").await.unwrap();
    let mut event = [0; 15];
    client.read_exact(&mut event).await.unwrap();
    assert_eq!(&event, b"data: resumed\n\n");
    // Half-close the upload while allowing the download to continue.
    client.shutdown().await.unwrap();
    assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
    peer.write_all(b"data: final\n\n").await.unwrap();
    peer.shutdown().await.unwrap();
    let mut remaining = vec![];
    client.read_to_end(&mut remaining).await.unwrap();
    assert_eq!(remaining, b"data: final\n\n");
    relay.await.unwrap().unwrap();
    assert!(core.connections().is_empty());
}

/// A relay in a hosted tunnel: client side, peer side and the relay task.
fn hosted_relay() -> (
    Arc<Core>,
    tokio::io::DuplexStream,
    tokio::io::DuplexStream,
    tokio::task::JoinHandle<Result<()>>,
) {
    let config = Config {
        internal_host_packet_io: true,
        ..Config::default()
    };
    let core = Core::new(config, Arc::new(clyntis_platform::DefaultHooks)).unwrap();
    let (client, inbound) = tokio::io::duplex(1024);
    let (outbound, peer) = tokio::io::duplex(1024);
    let owner = core.clone();
    let relay = tokio::spawn(async move {
        owner
            .relay(
                Box::new(inbound),
                Target::new("idle.test", 443).unwrap(),
                Box::new(outbound),
                "DIRECT".into(),
            )
            .await
    });
    (core, client, peer, relay)
}

async fn settle() {
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
}

#[tokio::test(start_paused = true)]
async fn hosted_relay_closes_after_thirty_silent_minutes() {
    let (core, mut client, mut peer, relay) = hosted_relay();
    client.write_all(b"ping").await.unwrap();
    peer.read_exact(&mut [0; 4]).await.unwrap();
    // Traffic restarts the idle period.
    tokio::time::advance(Duration::from_secs(29 * 60)).await;
    settle().await;
    peer.write_all(b"pong").await.unwrap();
    client.read_exact(&mut [0; 4]).await.unwrap();
    tokio::time::advance(Duration::from_secs(29 * 60)).await;
    settle().await;
    assert!(!relay.is_finished(), "closed before 30 silent minutes");
    tokio::time::advance(Duration::from_secs(61)).await;
    settle().await;
    assert!(relay.is_finished(), "silent relay outlived its idle limit");
    relay.await.unwrap().unwrap();
    assert!(core.connections().is_empty());
    assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
}

#[derive(Clone, Default)]
struct Captured(Arc<std::sync::Mutex<Vec<u8>>>);
impl std::io::Write for Captured {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
impl Captured {
    fn text(&self) -> String {
        String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
    }
}

#[tokio::test(start_paused = true)]
async fn closing_relays_log_how_long_they_lived_and_why() {
    let captured = Captured::default();
    let writer = captured.clone();
    let _logs = tracing::subscriber::set_default(
        tracing_subscriber::fmt()
            .with_max_level(tracing::Level::INFO)
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .finish(),
    );
    // A short connection that both sides close normally: no info line.
    let (_core, mut client, mut peer, relay) = hosted_relay();
    client.write_all(b"ping").await.unwrap();
    peer.read_exact(&mut [0; 4]).await.unwrap();
    client.shutdown().await.unwrap();
    assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
    peer.shutdown().await.unwrap();
    assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
    relay.await.unwrap().unwrap();
    assert!(!captured.text().contains("[CLOSE]"), "{}", captured.text());
    // One closed for silence: lifetime, bytes and reason.
    let (_core, mut client, mut peer, relay) = hosted_relay();
    client.write_all(b"ping").await.unwrap();
    peer.read_exact(&mut [0; 4]).await.unwrap();
    tokio::time::advance(Duration::from_secs(30 * 60 + 1)).await;
    settle().await;
    relay.await.unwrap().unwrap();
    let text = captured.text();
    assert!(
        text.contains("[CLOSE] idle.test:443 using DIRECT after 1801s up=4 down=0 reason=idle"),
        "{text}"
    );
}

#[tokio::test(start_paused = true)]
async fn hosted_relay_ends_a_silent_half_close_but_not_a_busy_one() {
    // The app finished sending and the download continues: kept open.
    let (_core, mut client, mut peer, relay) = hosted_relay();
    client.shutdown().await.unwrap();
    assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
    for _ in 0..3 {
        tokio::time::advance(Duration::from_secs(20)).await;
        settle().await;
        peer.write_all(b"chunk").await.unwrap();
        client.read_exact(&mut [0; 5]).await.unwrap();
    }
    assert!(
        !relay.is_finished(),
        "closed a half-closed relay still moving data"
    );
    // The peer then goes silent without closing: ended 30 s later.
    tokio::time::advance(Duration::from_secs(29)).await;
    settle().await;
    assert!(!relay.is_finished());
    tokio::time::advance(Duration::from_secs(2)).await;
    settle().await;
    assert!(relay.is_finished(), "silent half-closed relay was kept");
    relay.await.unwrap().unwrap();
}

#[tokio::test(start_paused = true)]
async fn desktop_relay_keeps_a_silent_half_close() {
    let core = Core::new(Config::default(), Arc::new(clyntis_platform::DefaultHooks)).unwrap();
    let (mut client, inbound) = tokio::io::duplex(1024);
    let (outbound, mut peer) = tokio::io::duplex(1024);
    let relay = tokio::spawn(async move {
        core.relay(
            Box::new(inbound),
            Target::new("idle.test", 443).unwrap(),
            Box::new(outbound),
            "DIRECT".into(),
        )
        .await
    });
    client.shutdown().await.unwrap();
    assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
    tokio::time::advance(Duration::from_secs(2 * 60 * 60)).await;
    settle().await;
    assert!(!relay.is_finished(), "desktop relays have no silence limit");
    relay.abort();
}

#[tokio::test]
async fn proxy_status_reports_details_and_the_last_probe() {
    let config = clyntis_config::Config::parse(
        b"proxies:\n  - {name: node, type: vless, server: 127.0.0.1, port: 9, uuid: 11111111-1111-4111-8111-111111111111, tls: true, flow: xtls-rprx-vision}\nrules: ['MATCH,node']\n",
    )
    .unwrap();
    let core = Core::new(config, Arc::new(clyntis_platform::DefaultHooks)).unwrap();
    let status = &core.proxy_status()["node"];
    assert_eq!(status["type"], "VLESS");
    assert_eq!(status["server"], "127.0.0.1:9");
    assert_eq!(status["security"], "tls");
    assert_eq!(status["flow"], "xtls-rprx-vision");
    assert!(status["delay"].is_null() && status["checked"].is_null());
    // Port 9 refuses: the failure is kept with its time.
    let result = core
        .probe("node", "http://example.com/", Duration::from_secs(2))
        .await;
    assert!(result.is_err());
    let status = &core.proxy_status()["node"];
    assert!(status["delay"].is_null());
    assert!(status["error"].as_str().is_some_and(|e| !e.is_empty()));
    assert!(status["checked"].as_u64().is_some());
}

#[tokio::test]
async fn xtls_vision_rejects_udp443_unless_udp443_flow_is_configured() {
    let config = clyntis_config::Config::parse(
        b"proxies:\n  - {name: v1, type: vless, server: 127.0.0.1, port: 9, uuid: 11111111-1111-4111-8111-111111111111, tls: true, flow: xtls-rprx-vision}\n  - {name: v2, type: vless, server: 127.0.0.1, port: 9, uuid: 11111111-1111-4111-8111-111111111111, tls: true, flow: xtls-rprx-vision-udp443}\nrules: ['MATCH,v1']\n",
    )
    .unwrap();
    let core = Core::new(config, Arc::new(clyntis_platform::DefaultHooks)).unwrap();
    let err = core
        .datagram_inner(&Target::new("1.1.1.1", 443).unwrap(), "v1", None)
        .await
        .err()
        .expect("xtls-rprx-vision must reject UDP/443")
        .to_string();
    assert!(err.contains("UDP/443"), "{err}");

    let err_udp443 = core
        .datagram_inner(&Target::new("1.1.1.1", 443).unwrap(), "v2", None)
        .await
        .err()
        .expect("port 9 refuses connection")
        .to_string();
    assert!(!err_udp443.contains("UDP/443"), "{err_udp443}");
}

#[test]
fn url_test_switches_when_the_current_member_fails() {
    let round = |direct: Option<u64>, tailscale: Option<u64>| {
        vec![
            ("DIRECT".to_owned(), direct),
            ("Tailscale".to_owned(), tailscale),
        ]
    };
    // At home: the LAN check answers directly.
    assert_eq!(
        url_test_choice(None, &round(Some(2), Some(60)), 20).as_deref(),
        Some("DIRECT")
    );
    // Away: DIRECT fails, so the slower Tailscale wins even though DIRECT's
    // last successful delay was far lower.
    assert_eq!(
        url_test_choice(Some("DIRECT"), &round(None, Some(60)), 20).as_deref(),
        Some("Tailscale")
    );
    // Back home: DIRECT is faster by more than the tolerance.
    assert_eq!(
        url_test_choice(Some("Tailscale"), &round(Some(2), Some(60)), 20).as_deref(),
        Some("DIRECT")
    );
    // Within the tolerance the current member stays.
    assert_eq!(
        url_test_choice(Some("Tailscale"), &round(Some(50), Some(60)), 20).as_deref(),
        Some("Tailscale")
    );
    // Nothing works: keep whatever was selected.
    assert_eq!(
        url_test_choice(Some("DIRECT"), &round(None, None), 20),
        None
    );
}

#[tokio::test]
async fn connections_show_the_domain_behind_a_fake_ip() {
    let mut config = Config::default();
    config.dns.enhanced_mode = "fake-ip".into();
    let core = Core::new(config, Arc::new(clyntis_platform::DefaultHooks)).unwrap();
    let fake = core.resolver.fake_address("example.com", false).unwrap();
    let target = Target::new(fake.to_string(), 443).unwrap();
    let (inbound, _client) = tokio::io::duplex(64);
    let (outbound, _server) = tokio::io::duplex(64);
    let relay = {
        let core = core.clone();
        tokio::spawn(async move {
            core.relay_io(inbound, target, Box::new(outbound), "DIRECT".into())
                .await
        })
    };
    tokio::time::sleep(Duration::from_millis(50)).await;
    let hosts: Vec<String> = core
        .connections()
        .into_iter()
        .map(|c| c.metadata.host)
        .collect();
    assert_eq!(hosts, ["example.com"]);
    relay.abort();
}

#[tokio::test]
async fn route_test_reports_the_rule_and_the_selected_node() {
    let config = Config::parse(b"secret: s\nproxy-groups:\n- {name: Outer, type: select, proxies: [Inner, REJECT]}\n- {name: Inner, type: select, proxies: [DIRECT, REJECT]}\nrules: ['DOMAIN-SUFFIX,example.com,Outer', 'IP-CIDR,10.0.0.0/8,REJECT,no-resolve', 'MATCH,Inner']\n").unwrap();
    let core = Core::new(config, Arc::new(clyntis_platform::DefaultHooks)).unwrap();
    let test = |body: &'static str| api_call(core.clone(), "POST", "/rules/test", body, true);
    let (status, result) = test(r#"{"target":"https://WWW.Example.com/path"}"#).await;
    assert_eq!(status, 200);
    assert_eq!(result["host"], "www.example.com");
    assert_eq!(result["port"], 443);
    assert_eq!(result["rule"], "DOMAIN-SUFFIX,example.com,Outer");
    assert_eq!(result["index"], 0);
    assert_eq!(result["matched"], "DomainSuffix(example.com)");
    assert_eq!(
        result["chain"],
        serde_json::json!(["Outer", "Inner", "DIRECT"])
    );
    assert_eq!(result["node"], "DIRECT");
    let (_, result) = test(r#"{"target":"10.1.2.3","port":22}"#).await;
    assert_eq!(
        (result["node"].as_str(), result["index"].as_u64()),
        (Some("REJECT"), Some(1))
    );
    assert_eq!(
        (result["ip"].as_str(), result["port"].as_u64()),
        (Some("10.1.2.3"), Some(22))
    );
    core.select("Inner", "REJECT").unwrap();
    let (_, result) = test(r#"{"target":"192.0.2.1","network":"udp"}"#).await;
    assert_eq!(result["matched"], "Match");
    assert_eq!(result["chain"], serde_json::json!(["Inner", "REJECT"]));
    core.set_mode(clyntis_config::Mode::Global);
    let (_, result) = test(r#"{"target":"example.org"}"#).await;
    assert_eq!(
        (result["matched"].as_str(), result["mode"].as_str()),
        (Some("Mode(Global)"), Some("global"))
    );
    assert_eq!(
        result["chain"],
        serde_json::json!(["Outer", "Inner", "REJECT"])
    );
    assert!(result["rule"].is_null());
    assert_eq!(test(r#"{"target":"exa mple.com"}"#).await.0, 400);
    let (status, audit) = api_call(core.clone(), "GET", "/dns/leak", "", true).await;
    assert_eq!((status, audit["leaking"].as_bool()), (200, Some(false)));
    assert_eq!(
        test(r#"{"target":"example.com","network":"icmp"}"#).await.0,
        400
    );
}

#[tokio::test]
async fn adblock_refuses_dns_and_connections_and_counts_them() {
    let dir = std::env::temp_dir().join(format!("meta-adblock-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(dir.join("adblock")).unwrap();
    // A fresh cached list: nothing is downloaded.
    std::fs::write(
        dir.join("adblock/test.list"),
        "payload:\n  - '+.ads.test'\n",
    )
    .unwrap();
    let mut config = clyntis_config::Config::parse(
        b"dns: {enhanced-mode: fake-ip}\nadblock:\n  enable: true\n  lists: [{name: test, url: 'https://example.invalid/list.yaml'}]\n  allow: [keep.ads.test]\nrules: ['MATCH,DIRECT']\n",
    )
    .unwrap();
    config.directory = dir.clone();
    let core = Core::new(config, Arc::new(clyntis_platform::DefaultHooks)).unwrap();
    core.prepare_resources(false).await.unwrap();
    let query = |name: &str| {
        let mut message = hickory_proto::op::Message::new();
        message.set_id(7).add_query(hickory_proto::op::Query::query(
            hickory_proto::rr::Name::from_ascii(name).unwrap(),
            hickory_proto::rr::RecordType::A,
        ));
        message.to_vec().unwrap()
    };
    let code = |bytes: Vec<u8>| {
        hickory_proto::op::Message::from_vec(&bytes)
            .unwrap()
            .response_code()
    };
    let nx = hickory_proto::op::ResponseCode::NXDomain;
    assert_eq!(
        code(core.resolver.answer(&query("x.ads.test.")).await.unwrap()),
        nx
    );
    assert_ne!(
        code(
            core.resolver
                .answer(&query("keep.ads.test."))
                .await
                .unwrap()
        ),
        nx
    );
    assert_ne!(
        code(core.resolver.answer(&query("example.com.")).await.unwrap()),
        nx
    );
    let decision = core
        .route_decision(&Target::new("y.ads.test", 443).unwrap(), "tcp")
        .await
        .unwrap();
    assert_eq!(
        (decision.node.as_str(), decision.rule.as_str()),
        ("REJECT", "Adblock")
    );
    // Route tests report the block without counting it.
    let tested = core
        .test_route(&Target::new("t.ads.test", 443).unwrap(), "tcp")
        .await
        .unwrap();
    assert_eq!(
        (tested.node.as_str(), tested.matched.as_str()),
        ("REJECT", "Adblock")
    );
    let status = core.adblock_status();
    assert_eq!(status["enabled"], true);
    assert_eq!(status["total"], 2);
    assert_eq!(status["dns"], 1);
    assert_eq!(status["connections"], 1);
    assert_eq!(status["lists"][0]["entries"], 1);
    assert_eq!(status["recent"][0]["domain"], "y.ads.test");
    // The allowlist changes without a restart.
    core.set_adblock_allow(vec!["ads.test".into()]).unwrap();
    assert_ne!(
        code(core.resolver.answer(&query("x.ads.test.")).await.unwrap()),
        nx
    );
    // A resource refresh keeps it, whether the lists are reused or rebuilt.
    core.prepare_resources(false).await.unwrap();
    assert_ne!(
        code(core.resolver.answer(&query("z.ads.test.")).await.unwrap()),
        nx
    );
    std::fs::write(
        dir.join("adblock/test.list"),
        "payload:\n  - '+.ads.test'\n  - '+.more.test'\n",
    )
    .unwrap();
    core.prepare_resources(false).await.unwrap();
    assert_eq!(core.adblock_status()["lists"][0]["entries"], 2);
    assert_ne!(
        code(core.resolver.answer(&query("w.ads.test.")).await.unwrap()),
        nx
    );
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn adblock_closes_resolver_bypasses_and_answers_null() {
    let dir = std::env::temp_dir().join(format!("meta-adblock-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(dir.join("adblock")).unwrap();
    std::fs::write(
        dir.join("adblock/test.list"),
        "payload:\n  - '+.ads.test'\n  - IP-CIDR,198.51.100.0/24,no-resolve\n",
    )
    .unwrap();
    let parse = |extra: &str| {
        let mut config = clyntis_config::Config::parse(
            format!("dns: {{enhanced-mode: fake-ip}}\nadblock:\n  enable: true\n  lists: [{{name: test, url: 'https://example.invalid/list.yaml'}}]\n{extra}rules: ['MATCH,DIRECT']\n").as_bytes(),
        )
        .unwrap();
        config.directory = dir.clone();
        Core::new(config, Arc::new(clyntis_platform::DefaultHooks)).unwrap()
    };
    let core = parse("  dns-answer: null\n  allow: [ok.ads.test]\n");
    core.prepare_resources(false).await.unwrap();
    let route = |host: &str, port: u16, network: &'static str| {
        let core = core.clone();
        let target = Target::new(host, port).unwrap();
        async move {
            let decision = core.route_decision(&target, network).await.unwrap();
            (decision.node, decision.rule)
        }
    };
    let rejected = |rule: &str| ("REJECT".to_string(), rule.to_string());
    // Listed domain is refused, unless the user allows it.
    assert_eq!(route("x.ads.test", 443, "tcp").await, rejected("Adblock"));
    assert_eq!(route("ok.ads.test", 443, "tcp").await.0, "DIRECT");
    // Listed addresses, and QUIC only when the destination has no name.
    assert_eq!(
        route("198.51.100.7", 443, "tcp").await,
        rejected("Adblock(IP)")
    );
    assert_eq!(
        route("203.0.113.9", 443, "udp").await,
        rejected("Adblock(QUIC)")
    );
    assert_eq!(route("203.0.113.9", 443, "tcp").await.0, "DIRECT");
    assert_eq!(route("www.example.com", 443, "udp").await.0, "DIRECT");
    assert_eq!(core.adblock_status()["entries"], 2);

    let answer = |core: &Arc<Core>, name: &str| {
        let core = core.clone();
        let mut message = hickory_proto::op::Message::new();
        message.set_id(7).add_query(hickory_proto::op::Query::query(
            hickory_proto::rr::Name::from_ascii(name).unwrap(),
            hickory_proto::rr::RecordType::A,
        ));
        async move {
            let bytes = core
                .resolver
                .answer(&message.to_vec().unwrap())
                .await
                .unwrap();
            hickory_proto::op::Message::from_vec(&bytes).unwrap()
        }
    };
    // `null` answers listed names with 0.0.0.0.
    let listed = answer(&core, "x.ads.test.").await;
    assert_eq!(
        listed.response_code(),
        hickory_proto::op::ResponseCode::NoError
    );
    assert_eq!(
        listed.answers()[0].data().ip_addr(),
        Some(std::net::Ipv4Addr::UNSPECIFIED.into())
    );

    // QUIC fallback can be turned off, and legacy `block-httpdns` still parses.
    let core = parse("  block-httpdns: false\n  quic-fallback: false\n");
    core.prepare_resources(false).await.unwrap();
    for (host, port, network) in [("1.1.1.1", 443, "tcp"), ("203.0.113.9", 443, "udp")] {
        let decision = core
            .route_decision(&Target::new(host, port).unwrap(), network)
            .await
            .unwrap();
        assert_eq!(decision.node, "DIRECT", "{host}:{port}/{network}");
    }
    assert_eq!(
        answer(&core, "x.ads.test.").await.response_code(),
        hickory_proto::op::ResponseCode::NXDomain
    );
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn saved_profile_is_written_only_after_a_change() {
    let dir = std::env::temp_dir().join(format!("meta-profile-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let mut config = clyntis_config::Config::parse(
        b"dns: {enhanced-mode: fake-ip}\nprofile: {store-selected: true, store-fake-ip: true}\nrules: ['MATCH,DIRECT']\n",
    )
    .unwrap();
    config.directory = dir.clone();
    let core = Core::new(config, Arc::new(clyntis_platform::DefaultHooks)).unwrap();
    let path = dir.join(".meta-profile.json");
    core.save_profile().unwrap();
    assert!(path.exists());
    std::fs::remove_file(&path).unwrap();
    core.save_profile().unwrap();
    assert!(!path.exists(), "unchanged profile rewritten");
    let ip = core.resolver.fake_address("saved.test", false).unwrap();
    // Queries of a known name change nothing worth saving.
    core.resolver.fake_address("saved.test", false).unwrap();
    core.save_profile().unwrap();
    let saved = std::fs::read_to_string(&path).unwrap();
    assert!(saved.contains("saved.test") && saved.contains(&ip.to_string()));
    std::fs::remove_file(&path).unwrap();
    core.resolver.fake_address("saved.test", false).unwrap();
    core.save_profile().unwrap();
    assert!(!path.exists());
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn a_panicking_packet_loop_stops_the_core() {
    struct Panics;
    #[async_trait::async_trait]
    impl clyntis_platform::PacketIo for Panics {
        async fn recv(&self, _: &mut [u8]) -> anyhow::Result<usize> {
            panic!("packet source failed");
        }
        async fn send(&self, _: &[u8]) -> anyhow::Result<()> {
            Ok(())
        }
    }
    let config = Config::parse(b"tun: {enable: true}\nrules: ['MATCH,DIRECT']\n").unwrap();
    let core = Core::new(config, Arc::new(clyntis_platform::DefaultHooks)).unwrap();
    let running = core
        .start_with_packets(Some(Arc::new(Panics)))
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(5), core.stop.cancelled())
        .await
        .expect("the core kept running after its packet loop panicked");
    assert_eq!(core.packet_phase(), crate::packet::Phase::Stopped as u32);
    drop(running);
}

#[tokio::test]
async fn packet_phase_and_turns_track_waiting_and_stopped() {
    struct IdleIo;
    #[async_trait::async_trait]
    impl clyntis_platform::PacketIo for IdleIo {
        async fn recv(&self, _: &mut [u8]) -> anyhow::Result<usize> {
            std::future::pending().await
        }
        async fn send(&self, _: &[u8]) -> anyhow::Result<()> {
            Ok(())
        }
    }
    let config = Config::parse(b"tun: {enable: true}\nrules: ['MATCH,DIRECT']\n").unwrap();
    let core = Core::new(config, Arc::new(clyntis_platform::DefaultHooks)).unwrap();
    assert_eq!(core.packet_phase(), crate::packet::Phase::Stopped as u32);
    assert_eq!(core.packet_turns(), 0);
    let running = core
        .start_with_packets(Some(Arc::new(IdleIo)))
        .await
        .unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while core.packet_turns() == 0 || core.packet_phase() != crate::packet::Phase::Waiting as u32 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "packet loop did not enter Phase::Waiting"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    running.shutdown().await;
    assert_eq!(core.packet_phase(), crate::packet::Phase::Stopped as u32);
}

/// The same name resolves to its LAN address at home and its public one
/// elsewhere, as the network the host reports changes.
#[tokio::test]
async fn network_overrides_switch_hosts_with_the_reported_network() {
    let config = Config::parse(
        concat!(
            "networks:\n",
            "  home:\n",
            "    ssid: Home\n",
            "    subnet: 192.168.2.0/24\n",
            "network-overrides:\n",
            "- network: home\n",
            "  hosts: {nas.example: 192.168.2.10}\n",
            "- network: '!home'\n",
            "  hosts: {nas.example: 203.0.113.7}\n",
        )
        .as_bytes(),
    )
    .unwrap();
    let core = Core::new(config, Arc::new(clyntis_platform::DefaultHooks)).unwrap();
    let home = clyntis_config::network::NetworkInfo {
        kind: Some("wifi".into()),
        ssid: Some("Home".into()),
        addresses: vec!["192.168.2.241".parse().unwrap()],
        gateways: vec!["192.168.2.1".parse().unwrap()],
    };
    let away = clyntis_config::network::NetworkInfo {
        kind: Some("cellular".into()),
        addresses: vec!["10.88.1.2".parse().unwrap()],
        ..Default::default()
    };
    let resolve = |core: &Arc<Core>| {
        let core = core.clone();
        async move { core.resolver.lookup("nas.example", 443).await.unwrap()[0] }
    };
    core.set_network(home.clone()).unwrap();
    assert_eq!(resolve(&core).await, "192.168.2.10:443".parse().unwrap());
    assert_eq!(
        core.network_status()["networks"],
        serde_json::json!(["home"])
    );
    core.set_network(away).unwrap();
    assert_eq!(resolve(&core).await, "203.0.113.7:443".parse().unwrap());
    assert_eq!(core.network_status()["override"], "!home");
    core.set_network(home).unwrap();
    assert_eq!(resolve(&core).await, "192.168.2.10:443".parse().unwrap());
}

/// `NETWORK-NAME` follows the reported network, in rules compiled before and
/// after the change.
#[tokio::test]
async fn network_name_rules_follow_the_reported_network() {
    let config = Config::parse(
        concat!(
            "networks:\n",
            "  home:\n",
            "    subnet: 192.168.2.0/24\n",
            "rules:\n",
            "- AND,((NETWORK-NAME,home),(DOMAIN,nas.example)),DIRECT\n",
            "- DOMAIN,nas.example,REJECT\n",
            "- MATCH,DIRECT\n",
        )
        .as_bytes(),
    )
    .unwrap();
    let core = Core::new(config, Arc::new(clyntis_platform::DefaultHooks)).unwrap();
    let route = |core: &Arc<Core>| {
        let core = core.clone();
        async move {
            core.route_decision(&Target::new("nas.example", 443).unwrap(), "tcp")
                .await
                .unwrap()
                .node
        }
    };
    let on = |address: &str| clyntis_config::network::NetworkInfo {
        addresses: vec![address.parse().unwrap()],
        ..Default::default()
    };
    // Unknown network: not home.
    assert_eq!(route(&core).await, "REJECT");
    core.set_network(on("192.168.2.241")).unwrap();
    assert_eq!(route(&core).await, "DIRECT");
    // Recompiled rules start from the current network.
    let rules = core.policy.read().unwrap().raw_rules.clone();
    core.replace_rules(rules).unwrap();
    assert_eq!(route(&core).await, "DIRECT");
    core.set_network(on("10.88.1.2")).unwrap();
    assert_eq!(route(&core).await, "REJECT");
}

#[tokio::test]
async fn traffic_details_tracks_active_and_closed_connections() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let core = Core::new(Config::default(), Arc::new(clyntis_platform::DefaultHooks)).unwrap();
        let (mut client, inbound) = tokio::io::duplex(1024);
        let (outbound, mut peer) = tokio::io::duplex(1024);
        let owner = core.clone();
        let relay = tokio::spawn(async move {
            owner
                .relay(
                    Box::new(inbound),
                    Target::new("api.example.test", 443).unwrap(),
                    Box::new(outbound),
                    Routed {
                        node: "ProxyA".into(),
                        rule: "DomainSuffix(example.test)".into(),
                        source: "127.0.0.1".into(),
                        local_ip: None,
                    },
                )
                .await
        });

        client.write_all(b"hello!").await.unwrap();
        let mut buf = [0u8; 6];
        peer.read_exact(&mut buf).await.unwrap();
        peer.write_all(b"world!").await.unwrap();
        client.read_exact(&mut buf).await.unwrap();

        let (status, active_body) =
            api_call(core.clone(), "GET", "/traffic/details", "", false).await;
        assert_eq!(status, 200);
        assert_eq!(active_body["uploadTotal"], 6);
        assert_eq!(active_body["downloadTotal"], 6);
        assert_eq!(active_body["activeConnections"], 1);
        assert_eq!(active_body["totalConnections"], 1);
        assert_eq!(active_body["totalHosts"], 1);
        assert_eq!(active_body["hosts"][0]["host"], "api.example.test");
        assert_eq!(active_body["hosts"][0]["upload"], 6);
        assert_eq!(active_body["hosts"][0]["download"], 6);
        assert_eq!(active_body["hosts"][0]["activeConnections"], 1);
        assert_eq!(active_body["hosts"][0]["totalConnections"], 1);
        assert_eq!(active_body["connections"][0]["active"], true);

        let conn_id = active_body["connections"][0]["id"].as_str().unwrap();
        let (close_status, _) = api_call(
            core.clone(),
            "DELETE",
            &format!("/connections/{conn_id}"),
            "",
            false,
        )
        .await;
        assert_eq!(close_status, 200);
        relay.await.unwrap().unwrap();

        let (status, closed_body) =
            api_call(core.clone(), "GET", "/traffic/details", "", false).await;
        assert_eq!(status, 200);
        assert_eq!(closed_body["uploadTotal"], 6);
        assert_eq!(closed_body["downloadTotal"], 6);
        assert_eq!(closed_body["activeConnections"], 0);
        assert_eq!(closed_body["totalConnections"], 1);
        assert_eq!(closed_body["totalHosts"], 1);
        assert_eq!(closed_body["hostsEvicted"], false);
        assert_eq!(closed_body["matchingActiveConnections"], 0);
        assert_eq!(closed_body["matchingClosedConnections"], 1);
        assert_eq!(closed_body["retainedClosedConnections"], 1);
        assert_eq!(closed_body["hosts"][0]["host"], "api.example.test");
        assert_eq!(closed_body["hosts"][0]["activeConnections"], 0);
        assert_eq!(closed_body["hosts"][0]["totalConnections"], 1);
        assert_eq!(closed_body["connections"][0]["active"], false);

        let (drill_status, drill_body) = api_call(
            core,
            "GET",
            "/traffic/details?host=API.example.test.",
            "",
            false,
        )
        .await;
        assert_eq!(drill_status, 200);
        assert_eq!(drill_body["connectionHost"], "api.example.test");
        assert_eq!(drill_body["matchingActiveConnections"], 0);
        assert_eq!(drill_body["matchingClosedConnections"], 1);
        assert_eq!(drill_body["retainedClosedConnections"], 1);
        assert_eq!(drill_body["connections"][0]["host"], "api.example.test");
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn vless_dialer_proxy_chains_through_relay_and_guards_cycles() {
    use tokio::net::TcpListener;

    // Dummy direct listener on exit_port: must NEVER receive a connection when
    // `exit` is configured with `dialer-proxy: relay`.
    let exit_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let exit_port = exit_listener.local_addr().unwrap().port();
    let direct_hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = Arc::clone(&direct_hits);
    let exit_guard = tokio::spawn(async move {
        while exit_listener.accept().await.is_ok() {
            hits_clone.fetch_add(1, Ordering::SeqCst);
        }
    });

    // Relay VLESS server: expects outer VLESS header for `127.0.0.1:exit_port`,
    // then inner VLESS header for `inner.example.test:80` inside the same stream.
    let relay_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let relay_port = relay_listener.local_addr().unwrap().port();
    let relay_uuid = uuid::Uuid::parse_str("11111111-2222-3333-4444-555555555555").unwrap();
    let exit_uuid = uuid::Uuid::parse_str("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee").unwrap();
    let expected_outer = clyntis_protocol::vless::request(
        relay_uuid,
        &Target::new("127.0.0.1", exit_port).unwrap(),
        1,
        "",
    )
    .unwrap();
    let expected_inner = clyntis_protocol::vless::request(
        exit_uuid,
        &Target::new("inner.example.test", 80).unwrap(),
        1,
        "",
    )
    .unwrap();
    let relay_task = tokio::spawn(async move {
        let (mut stream, _) = relay_listener.accept().await.unwrap();
        let mut outer_buf = vec![0u8; expected_outer.len()];
        stream.read_exact(&mut outer_buf).await.unwrap();
        assert_eq!(outer_buf, expected_outer);
        // Outer VLESS response header [version=0, addons_len=0]
        stream.write_all(&[0, 0]).await.unwrap();
        stream.flush().await.unwrap();

        let mut inner_buf = vec![0u8; expected_inner.len()];
        stream.read_exact(&mut inner_buf).await.unwrap();
        assert_eq!(inner_buf, expected_inner);
        // Inner VLESS response header + payload
        stream.write_all(&[0, 0]).await.unwrap();
        stream.write_all(b"via-relay").await.unwrap();
        stream.flush().await.unwrap();
    });

    let yaml = format!(
        concat!(
            "proxies:\n",
            "- name: relay\n",
            "  type: vless\n",
            "  server: 127.0.0.1\n",
            "  port: {relay_port}\n",
            "  uuid: 11111111-2222-3333-4444-555555555555\n",
            "  tls: false\n",
            "- name: exit\n",
            "  type: vless\n",
            "  server: 127.0.0.1\n",
            "  port: {exit_port}\n",
            "  uuid: aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee\n",
            "  tls: false\n",
            "  dialer-proxy: relay-group\n",
            "- name: cycle-a\n",
            "  type: vless\n",
            "  server: 127.0.0.1\n",
            "  port: {exit_port}\n",
            "  uuid: aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee\n",
            "  tls: false\n",
            "  dialer-proxy: cycle-b\n",
            "- name: cycle-b\n",
            "  type: vless\n",
            "  server: 127.0.0.1\n",
            "  port: {exit_port}\n",
            "  uuid: aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee\n",
            "  tls: false\n",
            "  dialer-proxy: cycle-a\n",
            "proxy-groups:\n",
            "- name: relay-group\n",
            "  type: select\n",
            "  proxies: [relay]\n",
            "rules: ['MATCH,exit']\n",
        ),
        relay_port = relay_port,
        exit_port = exit_port
    );
    let core = Core::new(
        Config::parse(yaml.as_bytes()).unwrap(),
        Arc::new(clyntis_platform::DefaultHooks),
    )
    .unwrap();

    let (mut stream, node) = core
        .dial(&Target::new("inner.example.test", 80).unwrap(), None)
        .await
        .unwrap();
    assert_eq!(node, "exit");
    let mut payload = [0u8; 9];
    stream.read_exact(&mut payload).await.unwrap();
    assert_eq!(&payload, b"via-relay");
    relay_task.await.unwrap();
    assert_eq!(
        direct_hits.load(Ordering::SeqCst),
        0,
        "VLESS dialer-proxy must not dial the exit server directly"
    );

    // Cyclic dialer-proxy chain must fail cleanly via depth guard instead of infinite recursion.
    let err = core
        .dial(
            &Target::new("inner.example.test", 80).unwrap(),
            Some("cycle-a"),
        )
        .await
        .err()
        .expect("cyclic dialer-proxy must fail");
    assert!(
        format!("{err:#}").contains("too deep or cyclic"),
        "unexpected cycle error: {err:#}"
    );
    exit_guard.abort();
}

#[tokio::test]
async fn hysteria2_dialer_proxy_returns_explicit_error_instead_of_direct_udp() {
    let yaml = concat!(
        "proxies:\n",
        "- name: relay\n",
        "  type: vless\n",
        "  server: 127.0.0.1\n",
        "  port: 443\n",
        "  uuid: 11111111-2222-3333-4444-555555555555\n",
        "- name: hy2-chained\n",
        "  type: hysteria2\n",
        "  server: 127.0.0.1\n",
        "  port: 443\n",
        "  password: secret\n",
        "  dialer-proxy: relay\n",
        "rules: ['MATCH,hy2-chained']\n",
    );
    let core = Core::new(
        Config::parse(yaml.as_bytes()).unwrap(),
        Arc::new(clyntis_platform::DefaultHooks),
    )
    .unwrap();

    let tcp_err = core
        .dial(&Target::new("example.com", 443).unwrap(), None)
        .await
        .err()
        .expect("Hysteria2 TCP with dialer-proxy must fail explicitly");
    assert!(
        format!("{tcp_err:#}")
            .contains("proxy `hy2-chained`: dialer-proxy chaining is not supported for hysteria2 UDP transport"),
        "unexpected TCP error: {tcp_err:#}"
    );

    let udp_err = core
        .datagram(&Target::new("example.com", 443).unwrap())
        .await
        .err()
        .expect("Hysteria2 UDP with dialer-proxy must fail explicitly");
    assert!(
        format!("{udp_err:#}")
            .contains("proxy `hy2-chained`: dialer-proxy chaining is not supported for hysteria2 UDP transport"),
        "unexpected UDP error: {udp_err:#}"
    );
}

#[tokio::test]
async fn core_vless_grpc_connect_lazy_dials_tcp_only_once_across_two_streams() {
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let tcp_accepts = Arc::new(AtomicUsize::new(0));
    let accepts_clone = Arc::clone(&tcp_accepts);
    let target = Target::new("pooled.example.test", 80).unwrap();

    // Minimal HTTP/2 cleartext responder that serves multiple streams on a
    // single TCP connection and counts accepted TCP connections.
    let server_task = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        accepts_clone.fetch_add(1, Ordering::SeqCst);
        let mut preface = [0u8; 24];
        socket.read_exact(&mut preface).await.unwrap();
        assert_eq!(&preface, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
        // Send server SETTINGS (empty).
        socket
            .write_all(&[0, 0, 0, 4, 0, 0, 0, 0, 0])
            .await
            .unwrap();
        let mut streams = 0u8;
        let mut frame_hdr = [0u8; 9];
        while socket.read_exact(&mut frame_hdr).await.is_ok() {
            let len = ((frame_hdr[0] as usize) << 16)
                | ((frame_hdr[1] as usize) << 8)
                | (frame_hdr[2] as usize);
            let ftype = frame_hdr[3];
            let flags = frame_hdr[4];
            let sid = &frame_hdr[5..9];
            let mut payload = vec![0u8; len];
            if len > 0 && socket.read_exact(&mut payload).await.is_err() {
                break;
            }
            match ftype {
                4 if flags & 1 == 0 => {
                    // SETTINGS ACK
                    let _ = socket.write_all(&[0, 0, 0, 4, 1, 0, 0, 0, 0]).await;
                }
                1 => {
                    // HEADERS for a new gRPC stream: reply with :status 200 (HPACK 0x88)
                    // and a gRPC Gun frame containing VLESS response [0, 0] + "r1"/"r2".
                    streams += 1;
                    let mut resp_hdr = [0, 0, 1, 1, 4, 0, 0, 0, 0, 0x88];
                    resp_hdr[5..9].copy_from_slice(sid);
                    socket.write_all(&resp_hdr).await.unwrap();
                    let body = [0u8, 0, 0, 0, 6, 0x0a, 4, 0, 0, b'r', b'0' + streams];
                    let mut data_hdr = [0, 0, body.len() as u8, 0, 1, 0, 0, 0, 0];
                    data_hdr[5..9].copy_from_slice(sid);
                    socket.write_all(&data_hdr).await.unwrap();
                    socket.write_all(&body).await.unwrap();
                    socket.flush().await.unwrap();
                }
                6 if flags & 1 == 0 && len == 8 => {
                    // PING ACK
                    let mut ack = [0, 0, 8, 6, 1, 0, 0, 0, 0];
                    ack[5..9].copy_from_slice(sid);
                    let _ = socket.write_all(&ack).await;
                    let _ = socket.write_all(&payload).await;
                }
                _ => {}
            }
        }
    });

    let proxy_name = format!("grpc-lazy-{}", uuid::Uuid::new_v4());
    let yaml = format!(
        concat!(
            "proxies:\n",
            "- name: {proxy_name}\n",
            "  type: vless\n",
            "  server: 127.0.0.1\n",
            "  port: {port}\n",
            "  uuid: 11223344-5566-7788-99aa-bbccddeeff00\n",
            "  tls: false\n",
            "  network: grpc\n",
            "  grpc-opts:\n",
            "    grpc-service-name: gun\n",
            "    multi-mode: true\n",
            "    authority: front.example\n",
            "rules: ['MATCH,{proxy_name}']\n",
        ),
        proxy_name = proxy_name,
        port = port
    );
    let core = Core::new(
        Config::parse(yaml.as_bytes()).unwrap(),
        Arc::new(clyntis_platform::DefaultHooks),
    )
    .unwrap();

    let (mut s1, _) = core.dial(&target, None).await.unwrap();
    let mut b1 = [0u8; 2];
    s1.read_exact(&mut b1).await.unwrap();
    assert_eq!(&b1, b"r1");

    let (mut s2, _) = core.dial(&target, None).await.unwrap();
    let mut b2 = [0u8; 2];
    s2.read_exact(&mut b2).await.unwrap();
    assert_eq!(&b2, b"r2");

    assert_eq!(
        tcp_accepts.load(Ordering::SeqCst),
        1,
        "Core::vless_stream must reuse pooled gRPC HTTP/2 connection without a second TCP dial"
    );
    drop(s1);
    drop(s2);
    server_task.abort();
}

fn build_quic_initial_for_test(dcid: &[u8], pn: u32, frames: &[u8]) -> Vec<u8> {
    use hmac::Mac;
    const QUIC_V1: u32 = 0x0000_0001;
    const V1_SALT: [u8; 20] = [
        0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c,
        0xad, 0xcc, 0xbb, 0x7f, 0x0a,
    ];
    let hkdf_extract = |salt: &[u8], ikm: &[u8]| -> [u8; 32] {
        let mut mac = hmac::Hmac::<sha2::Sha256>::new_from_slice(salt).unwrap();
        mac.update(ikm);
        mac.finalize().into_bytes().into()
    };
    let hkdf_expand_label = |secret: &[u8; 32], label: &[u8], out_len: usize| -> Vec<u8> {
        let mut info = Vec::new();
        info.extend_from_slice(&(out_len as u16).to_be_bytes());
        info.push((6 + label.len()) as u8);
        info.extend_from_slice(b"tls13 ");
        info.extend_from_slice(label);
        info.push(0);
        info.push(1);
        let mut mac = hmac::Hmac::<sha2::Sha256>::new_from_slice(secret).unwrap();
        mac.update(&info);
        mac.finalize().into_bytes()[..out_len].to_vec()
    };
    let initial_secret = hkdf_extract(&V1_SALT, dcid);
    let client_secret: [u8; 32] = hkdf_expand_label(&initial_secret, b"client in", 32)
        .try_into()
        .unwrap();
    let key = hkdf_expand_label(&client_secret, b"quic key", 16);
    let iv = hkdf_expand_label(&client_secret, b"quic iv", 12);
    let hp = hkdf_expand_label(&client_secret, b"quic hp", 16);

    let pn_len = 2usize;
    let payload_len = pn_len + frames.len() + 16;
    let mut header = Vec::new();
    header.push(0xc0 | ((pn_len as u8) - 1));
    header.extend_from_slice(&QUIC_V1.to_be_bytes());
    header.push(dcid.len() as u8);
    header.extend_from_slice(dcid);
    header.push(0); // scid len
    header.push(0); // token len
    header.push(0x40 | ((payload_len >> 8) as u8));
    header.push((payload_len & 0xff) as u8);
    let pn_offset = header.len();
    let pn_bytes = pn.to_be_bytes();
    header.extend_from_slice(&pn_bytes[4 - pn_len..]);

    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&iv);
    let pn_be = (pn as u64).to_be_bytes();
    for i in 0..8 {
        nonce[4 + i] ^= pn_be[i];
    }

    let mut tag = [0u8; 16];
    let ct = boring::symm::encrypt_aead(
        boring::symm::Cipher::aes_128_gcm(),
        &key,
        Some(&nonce),
        &header,
        frames,
        &mut tag,
    )
    .unwrap();

    let mut packet = header;
    packet.extend_from_slice(&ct);
    packet.extend_from_slice(&tag);

    let mut crypter = boring::symm::Crypter::new(
        boring::symm::Cipher::aes_128_ecb(),
        boring::symm::Mode::Encrypt,
        &hp,
        None,
    )
    .unwrap();
    crypter.pad(false);
    let mut mask = [0u8; 32];
    let mut count = crypter
        .update(&packet[pn_offset + 4..pn_offset + 20], &mut mask)
        .unwrap();
    count += crypter.finalize(&mut mask[count..]).unwrap();
    assert!(count >= 16);
    packet[0] ^= mask[0] & 0x0f;
    for i in 0..pn_len {
        packet[pn_offset + i] ^= mask[1 + i];
    }
    packet
}

fn single_quic_initial_packet(host: &str) -> Vec<u8> {
    let record = sniff::tests::client_hello_with_alpn(host, &[b"h3"]);
    let handshake = &record[5..];
    let mut frames = vec![0x06, 0x00];
    let hlen = handshake.len();
    frames.push(0x40 | ((hlen >> 8) as u8));
    frames.push((hlen & 0xff) as u8);
    frames.extend_from_slice(handshake);
    while frames.len() < 64 {
        frames.push(0x00);
    }
    build_quic_initial_for_test(b"\x83\x94\xc8\xf0\x3e\x51\x57\x08", 1, &frames)
}

#[tokio::test]
async fn quic_sni_dispatch_respects_enable_ports_skip_force_override_and_reassembly() {
    let blocked_pkt = single_quic_initial_packet("blocked.example.test");
    let override_pkt = single_quic_initial_packet("override.example.test");
    let skip_pkt = single_quic_initial_packet("skip.example.test");

    // 1. sniffer.enable == false: NO QUIC sniffing occurs even on UDP/443.
    let disabled_core = Core::new(
        Config::parse(
            concat!(
                "sniffer:\n",
                "  enable: false\n",
                "  sniff:\n",
                "    QUIC: {ports: [443], override-destination: true}\n",
                "rules:\n",
                "- DOMAIN,blocked.example.test,REJECT\n",
                "- MATCH,DIRECT\n",
            )
            .as_bytes(),
        )
        .unwrap(),
        Arc::new(clyntis_platform::DefaultHooks),
    )
    .unwrap();
    let route = disabled_core
        .route_udp(
            &Target::new("198.51.100.7", 443).unwrap(),
            None,
            Some(&blocked_pkt),
        )
        .await
        .unwrap();
    assert_eq!(route.decision.node, "DIRECT");
    assert_eq!(route.route_target.host, "198.51.100.7");
    assert_eq!(route.destination.host, "198.51.100.7");

    // 2. sniffer.enable == true with custom QUIC ports, skip-domain, force-domain, override-destination: true.
    let enabled_core = Core::new(
        Config::parse(
            concat!(
                "sniffer:\n",
                "  enable: true\n",
                "  skip-domain: ['skip.example.test']\n",
                "  force-domain: ['forced.example.test']\n",
                "  sniff:\n",
                "    QUIC: {ports: [443, 8443], override-destination: true}\n",
                "rules:\n",
                "- DOMAIN,blocked.example.test,REJECT\n",
                "- MATCH,DIRECT\n",
            )
            .as_bytes(),
        )
        .unwrap(),
        Arc::new(clyntis_platform::DefaultHooks),
    )
    .unwrap();

    // Standard port 443: sniffs SNI and overrides destination.
    let route_443 = enabled_core
        .route_udp(
            &Target::new("198.51.100.7", 443).unwrap(),
            None,
            Some(&override_pkt),
        )
        .await
        .unwrap();
    assert_eq!(route_443.route_target.host, "override.example.test");
    assert_eq!(route_443.destination.host, "override.example.test");

    // Custom configured port 8443: sniffs SNI and overrides destination.
    let route_8443 = enabled_core
        .route_udp(
            &Target::new("198.51.100.7", 8443).unwrap(),
            None,
            Some(&override_pkt),
        )
        .await
        .unwrap();
    assert_eq!(route_8443.route_target.host, "override.example.test");
    assert_eq!(route_8443.destination.host, "override.example.test");

    // Unconfigured port 9443: NOT sniffed.
    let route_9443 = enabled_core
        .route_udp(
            &Target::new("198.51.100.7", 9443).unwrap(),
            None,
            Some(&override_pkt),
        )
        .await
        .unwrap();
    assert_eq!(route_9443.route_target.host, "198.51.100.7");
    assert_eq!(route_9443.destination.host, "198.51.100.7");

    // skip-domain: sniffed SNI matching skip-domain must be ignored.
    let route_skip = enabled_core
        .route_udp(
            &Target::new("198.51.100.7", 443).unwrap(),
            None,
            Some(&skip_pkt),
        )
        .await
        .unwrap();
    assert_eq!(route_skip.route_target.host, "198.51.100.7");
    assert_eq!(route_skip.destination.host, "198.51.100.7");

    // force-domain: domain target in force-domain is still sniffed and overridden.
    let route_forced = enabled_core
        .route_udp(
            &Target::new("forced.example.test", 443).unwrap(),
            None,
            Some(&override_pkt),
        )
        .await
        .unwrap();
    assert_eq!(route_forced.route_target.host, "override.example.test");
    assert_eq!(route_forced.destination.host, "override.example.test");

    // Multi-packet split QUIC Initial via route_udp_with_packets uses QuicInitialReassembler.
    let record = sniff::tests::client_hello_with_alpn("split.example.test", &[b"h3"]);
    let hs = &record[5..];
    let split = hs.len() / 2;
    let mut f1 = vec![0x06, 0x00, split as u8];
    f1.extend_from_slice(&hs[..split]);
    while f1.len() < 32 {
        f1.push(0x00);
    }
    let mut f2 = vec![0x06, split as u8, (hs.len() - split) as u8];
    f2.extend_from_slice(&hs[split..]);
    while f2.len() < 32 {
        f2.push(0x00);
    }
    let dcid = b"\xaa\xbb\xcc\xdd\x11\x22\x33\x44";
    let p1 = build_quic_initial_for_test(dcid, 1, &f1);
    let p2 = build_quic_initial_for_test(dcid, 2, &f2);
    let route_split = enabled_core
        .route_udp_with_packets(
            &Target::new("198.51.100.7", 443).unwrap(),
            None,
            &[&p1, &p2],
        )
        .await
        .unwrap();
    assert_eq!(route_split.route_target.host, "split.example.test");
    assert_eq!(route_split.destination.host, "split.example.test");

    // 3. override-destination: false routes by sniffed SNI while keeping original IP destination.
    let keep_ip_core = Core::new(
        Config::parse(
            concat!(
                "sniffer:\n",
                "  enable: true\n",
                "  sniff:\n",
                "    QUIC: {ports: [443], override-destination: false}\n",
                "rules:\n",
                "- MATCH,DIRECT\n",
            )
            .as_bytes(),
        )
        .unwrap(),
        Arc::new(clyntis_platform::DefaultHooks),
    )
    .unwrap();
    let route_keep = keep_ip_core
        .route_udp(
            &Target::new("198.51.100.7", 443).unwrap(),
            None,
            Some(&override_pkt),
        )
        .await
        .unwrap();
    assert_eq!(route_keep.route_target.host, "override.example.test");
    assert_eq!(route_keep.destination.host, "198.51.100.7");
}

#[tokio::test]
async fn core_respect_rules_wires_router_domain_classification_to_dns() {
    async fn start_fixed_udp_dns(ip: std::net::Ipv4Addr) -> (String, tokio::task::JoinHandle<()>) {
        use hickory_proto::op::{Message, MessageType};
        use hickory_proto::rr::{RData, Record, rdata::A};
        let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, peer)) = sock.recv_from(&mut buf).await {
                let Ok(mut msg) = Message::from_vec(&buf[..n]) else {
                    continue;
                };
                let qname = msg.queries()[0].name().clone();
                msg.set_message_type(MessageType::Response)
                    .add_answer(Record::from_rdata(qname, 60, RData::A(A(ip))));
                let _ = sock.send_to(&msg.to_vec().unwrap(), peer).await;
            }
        });
        (format!("udp://{addr}"), task)
    }

    let (primary_ns, t1) = start_fixed_udp_dns("192.0.2.10".parse().unwrap()).await;
    let (direct_ns, t2) = start_fixed_udp_dns("192.0.2.20".parse().unwrap()).await;
    let (fallback_ns, t3) = start_fixed_udp_dns("192.0.2.30".parse().unwrap()).await;

    let yaml = format!(
        concat!(
            "proxies:\n",
            "- name: p1\n",
            "  type: vless\n",
            "  server: 192.0.2.99\n",
            "  port: 443\n",
            "  uuid: 11223344-5566-7788-99aa-bbccddeeff00\n",
            "dns:\n",
            "  enable: true\n",
            "  enhanced-mode: redir-host\n",
            "  respect-rules: true\n",
            "  nameserver: ['{primary_ns}']\n",
            "  direct-nameserver: ['{direct_ns}']\n",
            "  fallback: ['{fallback_ns}']\n",
            "  fallback-filter:\n",
            "    geoip: false\n",
            "rules:\n",
            "- DOMAIN-SUFFIX,direct.test,DIRECT\n",
            "- DOMAIN-SUFFIX,proxy.test,p1\n",
            "- IP-CIDR,10.0.0.0/8,DIRECT\n",
            "- MATCH,p1\n",
        ),
        primary_ns = primary_ns,
        direct_ns = direct_ns,
        fallback_ns = fallback_ns,
    );
    let core = Core::new(
        Config::parse(yaml.as_bytes()).unwrap(),
        Arc::new(clyntis_platform::DefaultHooks),
    )
    .unwrap();

    // DIRECT rule -> direct-nameserver (192.0.2.20)
    let direct_addrs = core.resolver.lookup("api.direct.test", 443).await.unwrap();
    assert_eq!(direct_addrs[0].ip().to_string(), "192.0.2.20");

    // PROXY rule -> fallback (192.0.2.30)
    let proxy_addrs = core.resolver.lookup("api.proxy.test", 443).await.unwrap();
    assert_eq!(proxy_addrs[0].ip().to_string(), "192.0.2.30");

    // Unmatched domain hits IP-CIDR (needs resolution) -> undecided -> primary nameserver (192.0.2.10)
    let undecided_addrs = core
        .resolver
        .lookup("other.unknown.test", 443)
        .await
        .unwrap();
    assert_eq!(undecided_addrs[0].ip().to_string(), "192.0.2.10");

    // Switching mode to Direct dynamically classifies all domains as DIRECT -> direct-nameserver.
    core.set_mode(Mode::Direct);
    core.resolver.clear_cache();
    let mode_direct_addrs = core.resolver.lookup("api.proxy.test", 443).await.unwrap();
    assert_eq!(mode_direct_addrs[0].ip().to_string(), "192.0.2.20");

    t1.abort();
    t2.abort();
    t3.abort();
}

#[tokio::test]
async fn core_tailscale_udp_dispatch_uses_tailscale_node_instead_of_unsupported() {
    let base_yaml = concat!(
        "proxies:\n",
        "- name: ts\n",
        "  type: tailscale\n",
        "rules:\n",
        "- MATCH,ts\n",
    );
    let mut cfg_disabled = Config::parse(base_yaml.as_bytes()).unwrap();
    cfg_disabled.tailscale_enable = false;
    let core_disabled = Core::new(cfg_disabled, Arc::new(clyntis_platform::DefaultHooks)).unwrap();
    let err = core_disabled
        .datagram(&Target::new("100.64.0.2", 53).unwrap())
        .await
        .err()
        .expect("tailscale UDP with tailscale disabled must error");
    assert!(
        err.to_string().contains("Tailscale is turned off"),
        "expected tailscale-disabled error, got: {err:#}"
    );

    let mut cfg_enabled = Config::parse(base_yaml.as_bytes()).unwrap();
    cfg_enabled.tailscale_enable = true;
    let core_enabled = Core::new(cfg_enabled, Arc::new(clyntis_platform::DefaultHooks)).unwrap();
    let err = core_enabled
        .datagram(&Target::new("100.64.0.2", 53).unwrap())
        .await
        .err()
        .expect("tailscale UDP before start() must error");
    assert!(
        err.to_string().contains("Tailscale proxy is not running"),
        "expected tailscale-not-running error (not unsupported), got: {err:#}"
    );
}

#[tokio::test]
async fn xudp_pool_opens_second_multiplexer_when_first_reaches_capacity() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (accepted_tx, accepted_rx) = tokio::sync::oneshot::channel();
    let srv = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let _ = accepted_tx.send(());
        let mut buf = [0u8; 256];
        let _ = stream.read(&mut buf).await;
        tokio::time::sleep(Duration::from_secs(5)).await;
    });

    let yaml = format!(
        concat!(
            "proxies:\n",
            "- name: vless-xudp\n",
            "  type: vless\n",
            "  server: 127.0.0.1\n",
            "  port: {port}\n",
            "  uuid: 11223344-5566-7788-99aa-bbccddeeff00\n",
            "  xudp: true\n",
            "rules:\n",
            "- MATCH,vless-xudp\n",
        ),
        port = port
    );
    let core = Core::new(
        Config::parse(yaml.as_bytes()).unwrap(),
        Arc::new(clyntis_platform::DefaultHooks),
    )
    .unwrap();

    // Seed xudp_pool with a capacity-1 multiplexer that is already full.
    let (local, _peer) = tokio::io::duplex(4096);
    let full_mux = clyntis_protocol::xudp::Multiplexer::with_max_sessions(Box::new(local), 1);
    let _held = full_mux
        .session(Target::new("1.1.1.1", 53).unwrap(), None)
        .unwrap();
    assert!(full_mux.is_at_capacity());
    {
        let slot = core
            .xudp_pool
            .lock()
            .unwrap()
            .entry("vless-xudp".into())
            .or_default()
            .clone();
        slot.lock().await.insert(&full_mux);
    }

    // Opening a new datagram session must bypass the full mux and dial a fresh XUDP stream.
    let session = core
        .datagram(&Target::new("8.8.8.8", 53).unwrap())
        .await
        .expect("overflowing full XUDP mux must open a second multiplexer");
    tokio::time::timeout(Duration::from_secs(2), accepted_rx)
        .await
        .expect("timed out waiting for second XUDP mux TCP connection")
        .unwrap();
    drop(session);
    srv.abort();
}

#[tokio::test]
async fn xudp_cold_start_singleflights_concurrent_opens_per_proxy() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let accept_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let accept_count_srv = accept_count.clone();
    let srv = tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            accept_count_srv.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            tokio::spawn(async move {
                // Read VLESS request header (version 1 + uuid 16 + addons_len 1 + cmd 1 = 19B)
                // then send VLESS response header [0, 0] and keep stream open.
                let mut hdr = [0u8; 19];
                if s.read_exact(&mut hdr).await.is_ok() {
                    let _ = s.write_all(&[0, 0]).await;
                    let _ = tokio::io::copy(&mut s, &mut tokio::io::sink()).await;
                }
            });
        }
    });

    let uuid = "11111111-2222-3333-4444-555555555555";
    let yaml = format!(
        "proxies:\n  - {{name: vless-xudp, type: vless, server: 127.0.0.1, port: {port}, uuid: {uuid}, udp: true, xudp: true}}\nrules:\n  - MATCH,vless-xudp\n"
    );
    let core = Arc::new(
        Core::new(
            clyntis_config::Config::parse(yaml.as_bytes()).unwrap(),
            Arc::new(clyntis_platform::DefaultHooks),
        )
        .unwrap(),
    );

    let t1 = Target::new("1.1.1.1", 53).unwrap();
    let t2 = Target::new("8.8.8.8", 53).unwrap();
    let t3 = Target::new("9.9.9.9", 53).unwrap();
    let t4 = Target::new("1.0.0.1", 53).unwrap();
    let (r1, r2, r3, r4) = tokio::join!(
        core.datagram(&t1),
        core.datagram(&t2),
        core.datagram(&t3),
        core.datagram(&t4),
    );
    let _s1 = r1.unwrap();
    let _s2 = r2.unwrap();
    let _s3 = r3.unwrap();
    let _s4 = r4.unwrap();
    assert_eq!(
        accept_count.load(std::sync::atomic::Ordering::Relaxed),
        1,
        "concurrent cold-start XUDP opens to the same proxy must coalesce into 1 TCP stream"
    );
    srv.abort();
}
