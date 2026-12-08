use super::*;

#[test]
fn restores_valid_fake_entries_alongside_legacy_url_label() {
    let resolver = Resolver::new(
        Dns::default(),
        std::sync::Arc::new(clyntis_platform::DefaultHooks),
    );
    let valid_ip = resolver.fake_address("persist.test", false).unwrap();
    let mut entries = resolver.export_fake();
    entries.push((
        r"https\:\/\/im.dingtalk.com".into(),
        "198.18.0.35".parse().unwrap(),
    ));
    let next = Resolver::new(
        Dns::default(),
        std::sync::Arc::new(clyntis_platform::DefaultHooks),
    );
    next.import_fake(&entries).unwrap();
    assert_eq!(next.original(valid_ip).as_deref(), Some("persist.test"));
    assert_eq!(next.export_fake().len(), 1);
    assert_eq!(
        next.fake_address("new.test", false).unwrap(),
        "198.18.0.36".parse::<IpAddr>().unwrap()
    );
}

#[tokio::test]
async fn url_label_in_wire_query_cannot_poison_fake_ip_profile() {
    let resolver = Resolver::new(
        Dns::default(),
        std::sync::Arc::new(clyntis_platform::DefaultHooks),
    );
    let name = Name::from_labels([b"https://im".as_slice(), b"dingtalk", b"com"]).unwrap();
    let mut query = Message::new();
    query
        .set_id(87)
        .add_query(Query::query(name, RecordType::A));
    let response =
        Message::from_vec(&resolver.answer(&query.to_vec().unwrap()).await.unwrap()).unwrap();
    assert_eq!(response.id(), 87);
    assert_eq!(response.response_code(), ResponseCode::FormErr);
    assert!(resolver.export_fake().is_empty());
}
use hickory_proto::rr::rdata::SOA;
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

fn request(name: &str, id: u16) -> Message {
    let mut request = Message::new();
    request
        .set_id(id)
        .set_recursion_desired(true)
        .add_query(Query::query(Name::from_ascii(name).unwrap(), RecordType::A));
    request
}

#[tokio::test]
async fn dot_uses_dns_tcp_framing_inside_tls_stream() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let query = request("dot.test.", 77);
    let mut response = query.clone();
    response.set_message_type(hickory_proto::op::MessageType::Response);
    let expected = query.to_vec().unwrap();
    let reply = response.to_vec().unwrap();
    let (client, mut server) = tokio::io::duplex(4096);
    let task = tokio::spawn(async move {
        let length = server.read_u16().await.unwrap() as usize;
        let mut received = vec![0; length];
        server.read_exact(&mut received).await.unwrap();
        assert_eq!(received, expected);
        server.write_u16(reply.len() as u16).await.unwrap();
        server.write_all(&reply).await.unwrap();
    });
    let received = Resolver::exchange_stream(client, &query).await.unwrap();
    assert_eq!(received.id(), 77);
    task.await.unwrap();
}

/// A policy server reachable only at home (a LAN resolver) must not make
/// its names unresolvable elsewhere, nor slow every lookup by its timeout:
/// the plain nameservers answer, after a short head start the first time and
/// at once once the server is known to be silent on this network.
#[tokio::test]
async fn silent_policy_nameserver_falls_back_without_waiting_it_out() {
    tokio::time::timeout(Duration::from_secs(10), async {
        let silent = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut config = Dns {
            ipv6: false,
            nameserver: vec![udp.local_addr().unwrap().to_string()],
            ..Dns::default()
        };
        config.nameserver_policy.insert(
            "*.home.test".into(),
            clyntis_config::Strings::One(silent.local_addr().unwrap().to_string()),
        );
        let resolver = Resolver::new(config, Arc::new(clyntis_platform::DefaultHooks));
        resolver
            .configure(
                &Default::default(),
                None,
                &crate::resources::Resources::default(),
            )
            .unwrap();
        tokio::spawn(async move {
            let mut b = [0u8; 4096];
            loop {
                let (n, peer) = udp.recv_from(&mut b).await.unwrap();
                let mut reply = Message::from_vec(&b[..n]).unwrap();
                let name = reply.queries()[0].name().clone();
                reply.set_message_type(MessageType::Response);
                reply.add_answer(Record::from_rdata(
                    name,
                    60,
                    RData::A(A("192.0.2.10".parse().unwrap())),
                ));
                udp.send_to(&reply.to_vec().unwrap(), peer).await.unwrap();
            }
        });
        let expected: SocketAddr = "192.0.2.10:1443".parse().unwrap();
        let started = std::time::Instant::now();
        assert_eq!(
            resolver.lookup("bit.home.test", 1443).await.unwrap()[0],
            expected
        );
        let first = started.elapsed();
        assert!(
            first < Duration::from_secs(2),
            "first lookup took {first:?}"
        );
        let started = std::time::Instant::now();
        assert_eq!(
            resolver.lookup("nas.home.test", 1443).await.unwrap()[0],
            expected
        );
        let second = started.elapsed();
        assert!(
            second < Duration::from_millis(300),
            "second lookup took {second:?}"
        );
        drop(silent);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn policy_proxy_resolver_hosts_and_fake_persistence() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = udp.local_addr().unwrap().to_string();
        let mut config = Dns {
            ipv6: false,
            nameserver: vec!["127.0.0.1:1".into()],
            proxy_server_nameserver: vec![address.clone()],
            ..Dns::default()
        };
        config.nameserver_policy.insert(
            "+.policy.test".into(),
            clyntis_config::Strings::One(address),
        );
        let hooks: clyntis_platform::Hooks = Arc::new(clyntis_platform::DefaultHooks);
        let resolver = Resolver::new(config.clone(), hooks.clone());
        let mut hosts = std::collections::BTreeMap::new();
        hosts.insert(
            "local.test".into(),
            clyntis_config::Strings::One("192.0.2.8".into()),
        );
        hosts.insert(
            "alias.test".into(),
            clyntis_config::Strings::One("local.test".into()),
        );
        resolver
            .configure(&hosts, None, &crate::resources::Resources::default())
            .unwrap();
        let server = tokio::spawn(async move {
            let mut b = [0u8; 4096];
            for _ in 0..2 {
                let (n, peer) = udp.recv_from(&mut b).await.unwrap();
                let mut reply = Message::from_vec(&b[..n]).unwrap();
                let name = reply.queries()[0].name().clone();
                reply.set_message_type(MessageType::Response);
                reply.add_answer(Record::from_rdata(
                    name,
                    60,
                    RData::A(A("192.0.2.9".parse().unwrap())),
                ));
                udp.send_to(&reply.to_vec().unwrap(), peer).await.unwrap();
            }
        });
        assert_eq!(
            resolver.lookup("x.policy.test", 443).await.unwrap()[0],
            "192.0.2.9:443".parse::<SocketAddr>().unwrap()
        );
        assert_eq!(
            resolver.lookup_proxy("node.other.test", 443).await.unwrap()[0],
            "192.0.2.9:443".parse::<SocketAddr>().unwrap()
        );
        assert_eq!(
            resolver.lookup("alias.test", 80).await.unwrap()[0],
            "192.0.2.8:80".parse::<SocketAddr>().unwrap()
        );
        let host_answer = Message::from_vec(
            &resolver
                .answer(&request("local.test", 1).to_vec().unwrap())
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            host_answer.answers()[0].data(),
            &RData::A(A("192.0.2.8".parse().unwrap()))
        );
        let fake = resolver.fake_address("persist.test", false).unwrap();
        let saved = resolver.export_fake();
        let next = Resolver::new(config, hooks);
        next.import_fake(&saved).unwrap();
        assert_eq!(next.original(fake).as_deref(), Some("persist.test"));
        assert_eq!(next.fake_address("persist.test", false).unwrap(), fake);
        assert_ne!(next.fake_address("new.test", false).unwrap(), fake);
        // Saved under another fake-ip-range (or fake-ip-range6): dropped, and
        // the rest still restored, so changing a range does not stop the core.
        next.import_fake(&[
            ("old.test".into(), "8.8.8.8".parse().unwrap()),
            ("old6.test".into(), "fdfe:dcba:9875::5".parse().unwrap()),
            ("tun-peer4.test".into(), "198.18.0.2".parse().unwrap()),
            ("tun-res4.test".into(), "198.18.0.3".parse().unwrap()),
            (
                "tun-peer6.test".into(),
                "fdfe:dcba:9876::2".parse().unwrap(),
            ),
            ("tun-res6.test".into(), "fdfe:dcba:9876::3".parse().unwrap()),
            ("persist.test".into(), fake),
        ])
        .unwrap();
        assert_eq!(next.original("8.8.8.8".parse().unwrap()), None);
        assert_eq!(next.original("198.18.0.2".parse().unwrap()), None);
        assert_eq!(next.original("198.18.0.3".parse().unwrap()), None);
        assert_eq!(next.original("fdfe:dcba:9876::2".parse().unwrap()), None);
        assert_eq!(next.original("fdfe:dcba:9876::3".parse().unwrap()), None);
        assert_eq!(next.original(fake).as_deref(), Some("persist.test"));
        assert_ne!(
            next.fake_address("fresh4.test", false).unwrap(),
            "198.18.0.2".parse::<IpAddr>().unwrap()
        );
        assert_ne!(
            next.fake_address("fresh6.test", true).unwrap(),
            "fdfe:dcba:9876::2".parse::<IpAddr>().unwrap()
        );
        server.await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn lookup_and_bootstrap_accept_names_without_final_dot() {
    let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = udp.local_addr().unwrap().to_string();
    let resolver = Resolver::new(
        Dns {
            nameserver: vec![address.clone()],
            default_nameserver: vec![address],
            ipv6: false,
            ..Dns::default()
        },
        Arc::new(clyntis_platform::DefaultHooks),
    );
    let server = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(async move {
        let mut buffer = [0; 4096];
        for _ in 0..2 {
            let (n, peer) = udp.recv_from(&mut buffer).await.unwrap();
            let mut reply = Message::from_vec(&buffer[..n]).unwrap();
            let name = reply.queries()[0].name().clone();
            reply.set_message_type(MessageType::Response);
            reply.add_answer(Record::from_rdata(
                name,
                60,
                RData::A(A("192.0.2.9".parse().unwrap())),
            ));
            udp.send_to(&reply.to_vec().unwrap(), peer).await.unwrap();
        }
    }));
    tokio::time::timeout(Duration::from_secs(5), async {
        assert_eq!(
            resolver.lookup("echo.test", 443).await.unwrap(),
            vec!["192.0.2.9:443".parse::<SocketAddr>().unwrap()]
        );
        assert_eq!(
            resolver.bootstrap("dns.test", 853).await.unwrap(),
            "192.0.2.9:853".parse::<SocketAddr>().unwrap()
        );
        server.await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn cache_preserves_negative_answers_ttls_and_query_flags() {
    tokio::time::timeout(Duration::from_secs(5), async {
        for negative in [false, true] {
            let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let config = Dns {
                nameserver: vec![udp.local_addr().unwrap().to_string()],
                enhanced_mode: "redir-host".into(),
                ipv6: false,
                ..Dns::default()
            };
            let count = Arc::new(AtomicUsize::new(0));
            let received = count.clone();
            let server = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(async move {
                let mut buffer = [0; 4096];
                loop {
                    let (n, peer) = udp.recv_from(&mut buffer).await.unwrap();
                    let mut reply = Message::from_vec(&buffer[..n]).unwrap();
                    received.fetch_add(1, Ordering::Relaxed);
                    reply
                        .set_message_type(MessageType::Response)
                        .set_recursion_available(true);
                    if negative {
                        reply.set_response_code(ResponseCode::NXDomain);
                        reply.add_name_server(Record::from_rdata(
                            Name::from_ascii("test").unwrap(),
                            60,
                            RData::SOA(SOA::new(
                                Name::from_ascii("ns.test").unwrap(),
                                Name::from_ascii("hostmaster.test").unwrap(),
                                1,
                                60,
                                60,
                                60,
                                10,
                            )),
                        ));
                    } else {
                        reply.add_answer(Record::from_rdata(
                            reply.queries()[0].name().clone(),
                            30,
                            RData::A(A("192.0.2.1".parse().unwrap())),
                        ));
                    }
                    udp.send_to(&reply.to_vec().unwrap(), peer).await.unwrap();
                }
            }));
            let resolver = Resolver::new(config, Arc::new(clyntis_platform::DefaultHooks));
            for id in [10, 20] {
                let reply = Message::from_vec(
                    &resolver
                        .answer(&request("cache.test", id).to_vec().unwrap())
                        .await
                        .unwrap(),
                )
                .unwrap();
                assert_eq!(reply.id(), id);
                assert_eq!(
                    reply.response_code(),
                    if negative {
                        ResponseCode::NXDomain
                    } else {
                        ResponseCode::NoError
                    }
                );
                assert_eq!(reply.name_servers().len(), usize::from(negative));
            }
            assert_eq!(count.load(Ordering::Relaxed), 1);
            assert_eq!(resolver.lookup("cache.test", 80).await.is_err(), negative);
            assert_eq!(count.load(Ordering::Relaxed), 1);
            for entry in resolver.cache.lock().unwrap().entries.values_mut() {
                entry.inserted -= Duration::from_secs(2);
            }
            let reply = Message::from_vec(
                &resolver
                    .answer(&request("cache.test", 30).to_vec().unwrap())
                    .await
                    .unwrap(),
            )
            .unwrap();
            let ttl = if negative {
                reply.name_servers()[0].ttl()
            } else {
                reply.answers()[0].ttl()
            };
            assert_eq!(ttl, if negative { 58 } else { 28 });
            let mut different = request("cache.test", 40);
            different.set_checking_disabled(true);
            resolver.answer(&different.to_vec().unwrap()).await.unwrap();
            assert_eq!(count.load(Ordering::Relaxed), 2);
            for entry in resolver.cache.lock().unwrap().entries.values_mut() {
                let now = Instant::now();
                entry.expires = now;
                entry.stale_expires = now;
            }
            resolver
                .answer(&request("cache.test", 50).to_vec().unwrap())
                .await
                .unwrap();
            assert_eq!(count.load(Ordering::Relaxed), 3);
            drop(server);
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn exhausted_fake_pools_fail_without_overflow_or_mapping_reuse() {
    for (v4, v6) in [
        (
            "255.255.255.254/31",
            "ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffe/127",
        ),
        (
            "255.255.255.255/32",
            "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128",
        ),
    ] {
        let resolver = Resolver::new(
            Dns {
                fake_ip_range: v4.parse().unwrap(),
                fake_ip_range6: v6.parse().unwrap(),
                ..Dns::default()
            },
            Arc::new(clyntis_platform::DefaultHooks),
        );
        for kind in [RecordType::A, RecordType::AAAA] {
            let mut query = request("exhausted.test", 1);
            query.queries_mut()[0].set_query_type(kind);
            let response =
                Message::from_vec(&resolver.answer(&query.to_vec().unwrap()).await.unwrap())
                    .unwrap();
            assert_eq!(response.response_code(), ResponseCode::ServFail);
        }
    }
    let resolver = Resolver::new(
        Dns {
            fake_ip_range: "198.18.0.0/30".parse().unwrap(),
            ..Dns::default()
        },
        Arc::new(clyntis_platform::DefaultHooks),
    );
    let allocated = resolver.fake_address("first.test", false).unwrap();
    assert!(resolver.fake_address("second.test", false).is_err());
    assert_eq!(resolver.original(allocated).as_deref(), Some("first.test"));
    assert_eq!(
        resolver.fake_address("first.test", false).unwrap(),
        allocated
    );
}

#[test]
fn default_fake_ip_pools_skip_tun_slash30_and_slash126_reserved_subnets() {
    let resolver = Resolver::new(Dns::default(), Arc::new(clyntis_platform::DefaultHooks));
    assert_eq!(
        resolver.fake_address("v4.example", false).unwrap(),
        "198.18.0.4".parse::<IpAddr>().unwrap()
    );
    assert_eq!(
        resolver.fake_address("v6.example", true).unwrap(),
        "fdfe:dcba:9876::4".parse::<IpAddr>().unwrap()
    );
}

#[test]
fn fake_ip_capacity_evicts_the_least_recently_queried_without_reusing_addresses() {
    let resolver = Resolver::new(
        Dns {
            fake_ip_range: "198.18.0.0/29".parse().unwrap(),
            ..Dns::default()
        },
        Arc::new(clyntis_platform::DefaultHooks),
    );
    resolver.set_fake_capacity(3);
    let a = resolver.fake_address("a.test", false).unwrap();
    let b = resolver.fake_address("b.test", false).unwrap();
    let c = resolver.fake_address("c.test", false).unwrap();
    // Queried again: now the most recent, so b goes first.
    assert_eq!(resolver.fake_address("a.test", false).unwrap(), a);
    let d = resolver.fake_address("d.test", false).unwrap();
    assert_eq!(resolver.original(b), None);
    assert_eq!(resolver.original(a).as_deref(), Some("a.test"));
    // b's address is not handed out while unused ones remain.
    assert!(![a, b, c].contains(&d));
    let names: Vec<_> = resolver.export_fake().into_iter().map(|e| e.0).collect();
    assert_eq!(names, ["c.test", "d.test", "a.test"]);
    // The pool (offsets 2..=6) wraps around past live mappings, many times.
    for i in 0..50 {
        let ip = resolver.fake_address(&format!("n{i}.test"), false).unwrap();
        assert_eq!(resolver.original(ip), Some(format!("n{i}.test")));
        assert_eq!(resolver.export_fake().len(), 3);
    }
    // Restoring more than the capacity keeps the most recent.
    let next = Resolver::new(
        Dns {
            fake_ip_range: "198.18.0.0/29".parse().unwrap(),
            ..Dns::default()
        },
        Arc::new(clyntis_platform::DefaultHooks),
    );
    next.set_fake_capacity(2);
    next.import_fake(&resolver.export_fake()).unwrap();
    let kept: Vec<_> = next.export_fake().into_iter().map(|e| e.0).collect();
    assert_eq!(kept, ["n48.test", "n49.test"]);
}

/// A hosts entry (a LAN address for one network) wins over the same short
/// name in the tailnet; other tailnet names still resolve to 100.x.
#[tokio::test]
async fn hosts_entries_win_over_tailnet_names() {
    let resolver = Resolver::new(
        Dns::default(),
        std::sync::Arc::new(clyntis_platform::DefaultHooks),
    );
    resolver.set_tailnet_names(Some(Arc::new(|host: &str| {
        matches!(host, "pi5" | "nas").then(|| "100.104.16.87".parse().unwrap())
    })));
    let mut hosts = std::collections::BTreeMap::new();
    hosts.insert(
        "pi5".into(),
        clyntis_config::Strings::One("192.168.2.99".into()),
    );
    resolver
        .configure(&hosts, None, &crate::resources::Resources::default())
        .unwrap();
    assert_eq!(
        resolver.lookup("PI5.", 22).await.unwrap(),
        vec!["192.168.2.99:22".parse().unwrap()]
    );
    assert_eq!(
        resolver.lookup("nas", 22).await.unwrap(),
        vec!["100.104.16.87:22".parse().unwrap()]
    );
}

/// Answers every query on `udp` with `code` after `delay`, adding `answer`
/// to A queries; AAAA queries go unanswered unless `answer_aaaa`.
fn serve(
    udp: tokio::net::UdpSocket,
    code: ResponseCode,
    delay: Duration,
    answer: Option<&'static str>,
    answer_aaaa: bool,
) -> tokio_util::task::AbortOnDropHandle<()> {
    tokio_util::task::AbortOnDropHandle::new(tokio::spawn(async move {
        let udp = Arc::new(udp);
        let mut buffer = [0; 4096];
        loop {
            let (n, peer) = udp.recv_from(&mut buffer).await.unwrap();
            let mut reply = Message::from_vec(&buffer[..n]).unwrap();
            let query = reply.queries()[0].clone();
            if query.query_type() == RecordType::AAAA && !answer_aaaa {
                continue;
            }
            reply.set_message_type(MessageType::Response);
            reply.set_response_code(code);
            if let (Some(ip), RecordType::A) = (answer, query.query_type()) {
                reply.add_answer(Record::from_rdata(
                    query.name().clone(),
                    60,
                    RData::A(A(ip.parse().unwrap())),
                ));
            }
            let udp = udp.clone();
            tokio::spawn(async move {
                tokio::time::sleep(delay).await;
                let _ = udp.send_to(&reply.to_vec().unwrap(), peer).await;
            });
        }
    }))
}

#[tokio::test]
async fn failing_upstream_does_not_win_over_a_working_one() {
    for code in [ResponseCode::ServFail, ResponseCode::Refused] {
        let broken = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let working = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let resolver = Resolver::new(
            Dns {
                nameserver: vec![
                    broken.local_addr().unwrap().to_string(),
                    working.local_addr().unwrap().to_string(),
                ],
                ipv6: false,
                ..Dns::default()
            },
            Arc::new(clyntis_platform::DefaultHooks),
        );
        let _broken = serve(broken, code, Duration::ZERO, None, true);
        let _working = serve(
            working,
            ResponseCode::NoError,
            Duration::from_millis(100),
            Some("192.0.2.20"),
            true,
        );
        let addresses =
            tokio::time::timeout(Duration::from_secs(5), resolver.lookup("up.test", 443))
                .await
                .unwrap()
                .unwrap();
        assert_eq!(
            addresses,
            vec!["192.0.2.20:443".parse::<SocketAddr>().unwrap()],
            "{code}"
        );
    }
}

#[tokio::test]
async fn only_failing_upstreams_still_report_the_failure() {
    let broken = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let resolver = Resolver::new(
        Dns {
            nameserver: vec![broken.local_addr().unwrap().to_string()],
            ipv6: false,
            ..Dns::default()
        },
        Arc::new(clyntis_platform::DefaultHooks),
    );
    let _broken = serve(broken, ResponseCode::ServFail, Duration::ZERO, None, true);
    let error = tokio::time::timeout(Duration::from_secs(5), resolver.lookup("down.test", 443))
        .await
        .unwrap()
        .unwrap_err();
    assert!(format!("{error:#}").contains("rejected"), "{error:#}");
}

#[tokio::test]
async fn unanswered_aaaa_does_not_delay_an_ipv4_answer() {
    let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let resolver = Resolver::new(
        Dns {
            nameserver: vec![udp.local_addr().unwrap().to_string()],
            ipv6: true,
            ..Dns::default()
        },
        Arc::new(clyntis_platform::DefaultHooks),
    );
    let _server = serve(
        udp,
        ResponseCode::NoError,
        Duration::ZERO,
        Some("192.0.2.30"),
        false,
    );
    let started = std::time::Instant::now();
    let addresses = tokio::time::timeout(Duration::from_secs(5), resolver.lookup("v4.test", 443))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        addresses,
        vec!["192.0.2.30:443".parse::<SocketAddr>().unwrap()]
    );
    let took = started.elapsed();
    assert!(took < Duration::from_secs(1), "lookup took {took:?}");
}

#[tokio::test]
async fn fake_ip_returns_nodata_for_https_and_svcb_without_upstream() {
    let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = udp.local_addr().unwrap().to_string();
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_server = hits.clone();
    let _server = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        loop {
            let (n, peer) = udp.recv_from(&mut buf).await.unwrap();
            hits_server.fetch_add(1, Ordering::SeqCst);
            let mut reply = Message::from_vec(&buf[..n]).unwrap();
            reply
                .set_message_type(MessageType::Response)
                .set_recursion_available(true)
                .set_response_code(ResponseCode::NoError);
            udp.send_to(&reply.to_vec().unwrap(), peer).await.unwrap();
        }
    }));

    async fn query_type(resolver: &Resolver, name: &str, kind: RecordType) -> Message {
        let mut msg = Message::new();
        msg.set_id(42)
            .set_recursion_desired(true)
            .add_query(Query::query(Name::from_ascii(name).unwrap(), kind));
        let bytes = msg.to_vec().unwrap();
        Message::from_vec(&resolver.answer(&bytes).await.unwrap()).unwrap()
    }

    // 1. In fake-ip mode, HTTPS and SVCB return NODATA without hitting upstream.
    let fake_resolver = Resolver::new(
        Dns {
            enhanced_mode: "fake-ip".into(),
            nameserver: vec![upstream_addr.clone()],
            fake_ip_filter: vec!["excluded.test".into()],
            ..Dns::default()
        },
        Arc::new(clyntis_platform::DefaultHooks),
    );
    for kind in [RecordType::HTTPS, RecordType::SVCB] {
        let reply = query_type(&fake_resolver, "pbs.twimg.com.", kind).await;
        assert_eq!(reply.response_code(), ResponseCode::NoError);
        assert!(reply.answers().is_empty());
    }
    assert_eq!(hits.load(Ordering::SeqCst), 0);

    // 2. Excluded hosts in fake-ip-filter still forward HTTPS to upstream.
    let reply = query_type(&fake_resolver, "excluded.test.", RecordType::HTTPS).await;
    assert_eq!(reply.response_code(), ResponseCode::NoError);
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    // 3. In redir-host mode, HTTPS forwards to upstream, except hosts-mapped names.
    let mut hosts = std::collections::BTreeMap::new();
    hosts.insert(
        "pinned.test".into(),
        clyntis_config::Strings::One("127.0.0.1".into()),
    );
    let redir_resolver = Resolver::new(
        Dns {
            enhanced_mode: "redir-host".into(),
            nameserver: vec![upstream_addr],
            ..Dns::default()
        },
        Arc::new(clyntis_platform::DefaultHooks),
    );
    redir_resolver
        .configure(&hosts, None, &crate::resources::Resources::default())
        .unwrap();
    let reply = query_type(&redir_resolver, "pinned.test.", RecordType::HTTPS).await;
    assert_eq!(reply.response_code(), ResponseCode::NoError);
    assert!(reply.answers().is_empty());
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    let reply = query_type(&redir_resolver, "pbs.twimg.com.", RecordType::HTTPS).await;
    assert_eq!(reply.response_code(), ResponseCode::NoError);
    assert_eq!(hits.load(Ordering::SeqCst), 2);
}

#[test]
fn fake_ip_original_refreshes_lru_and_prevents_eviction() {
    let resolver = Resolver::new(
        Dns::default(),
        std::sync::Arc::new(clyntis_platform::DefaultHooks),
    );
    resolver.set_fake_capacity(3);
    let ip_a = resolver.fake_address("a.test", false).unwrap();
    let ip_b = resolver.fake_address("b.test", false).unwrap();
    let ip_c = resolver.fake_address("c.test", false).unwrap();

    let gen_before = resolver.fake_generation();
    assert_eq!(resolver.original(ip_a).as_deref(), Some("a.test"));
    assert_eq!(resolver.fake_generation(), gen_before);

    let ip_d = resolver.fake_address("d.test", false).unwrap();
    assert_eq!(resolver.original(ip_a).as_deref(), Some("a.test"));
    assert_eq!(resolver.original(ip_b), None);
    assert_eq!(resolver.original(ip_c).as_deref(), Some("c.test"));
    assert_eq!(resolver.original(ip_d).as_deref(), Some("d.test"));
}

#[tokio::test]
async fn pooled_doh_and_dot_connections_expire_after_idle_ttl() {
    let now = Instant::now();
    let expired_at = now - POOL_IDLE_TTL - Duration::from_secs(1);
    let fresh_at = now - Duration::from_secs(5);

    // 1. DoT pool discards expired connections on pop and returns fresh ones.
    let dot_pool: ConnPool<clyntis_protocol::BoxStream> = ConnPool::default();
    let dot_key = "tls://1.1.1.1:853";
    let (c1, _s1) = tokio::io::duplex(64);
    dot_pool.push_at(dot_key, Box::new(c1), expired_at);
    assert!(dot_pool.pop_at(dot_key, now).is_none());
    assert_eq!(dot_pool.len_for(dot_key), 0);

    let (c_old, _s_old) = tokio::io::duplex(64);
    let (c_fresh, _s_fresh) = tokio::io::duplex(64);
    dot_pool.push_at(dot_key, Box::new(c_old), expired_at);
    dot_pool.push_at(dot_key, Box::new(c_fresh), fresh_at);
    assert!(dot_pool.pop_at(dot_key, now).is_some());
    assert_eq!(dot_pool.len_for(dot_key), 0);

    // 2. DoH pool discards expired connections on pop_or_enter_handshake.
    let doh_pool: ConnPool<DohConn> = ConnPool::default();
    let doh_key = "https://1.1.1.1/dns-query";
    let (doh_client, _doh_server) = tokio::io::duplex(1024);
    let (sender, conn) = hyper::client::conn::http1::Builder::new()
        .handshake(hyper_util::rt::TokioIo::new(doh_client))
        .await
        .unwrap();
    let driver = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(conn));
    doh_pool.push_at(
        doh_key,
        DohConn {
            sender,
            _driver: driver,
        },
        expired_at,
    );
    match doh_pool.pop_or_enter_handshake_at(doh_key, now) {
        AcquireConn::Lead(guard) => {
            assert_eq!(doh_pool.len_for(doh_key), 0);
            guard.finish_ok();
        }
        AcquireConn::Conn(_) => panic!("expired DoH connection must not be reused"),
        AcquireConn::Wait(_) => panic!("unexpected inflight waiter"),
    }

    // 3. Resolver::clear_idle_pools clears DoH/DoT pools without wiping DNS cache.
    let resolver = Resolver::new(Dns::default(), Arc::new(clyntis_platform::DefaultHooks));
    resolver.seed_test_cache_entry();
    assert_eq!(resolver.cache_entry_count(), 1);
    let (dot_c, _dot_s) = tokio::io::duplex(64);
    resolver.dot_pool.push(dot_key, Box::new(dot_c));
    let (doh_c2, _doh_s2) = tokio::io::duplex(1024);
    let (sender2, conn2) = hyper::client::conn::http1::Builder::new()
        .handshake(hyper_util::rt::TokioIo::new(doh_c2))
        .await
        .unwrap();
    resolver.doh_pool.push(
        doh_key,
        DohConn {
            sender: sender2,
            _driver: tokio_util::task::AbortOnDropHandle::new(tokio::spawn(conn2)),
        },
    );
    assert_eq!(resolver.dot_pool.len_for(dot_key), 1);
    assert_eq!(resolver.doh_pool.len_for(doh_key), 1);

    resolver.clear_idle_pools();
    assert_eq!(resolver.dot_pool.len_for(dot_key), 0);
    assert_eq!(resolver.doh_pool.len_for(doh_key), 0);
    assert_eq!(resolver.cache_entry_count(), 1);
}

#[tokio::test(start_paused = true)]
async fn hung_pooled_dot_and_doh_connections_timeout_and_retry_fresh() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    // --- DoT: 4 hung pooled streams must time out once (POOLED_QUERY_TIMEOUT) and dial fresh ---
    let dot_pool: ConnPool<clyntis_protocol::BoxStream> = ConnPool::default();
    let dot_key = "tls://hung.test:853";
    let mut _hung_dot_servers = Vec::new();
    for _ in 0..MAX_POOLED_CONNS_PER_KEY {
        let (client, server) = tokio::io::duplex(4096);
        _hung_dot_servers.push(server);
        dot_pool.push(dot_key, Box::new(client));
    }

    let dot_dials = Arc::new(AtomicUsize::new(0));
    let mut dot_server_tasks = Vec::new();
    let start = tokio::time::Instant::now();
    let q1 = request("hung-dot.test.", 501);
    let reply = Resolver::query_dot_with(&dot_pool, dot_key, &q1, POOLED_QUERY_TIMEOUT, || {
        let dials = Arc::clone(&dot_dials);
        let (client, mut server) = tokio::io::duplex(4096);
        let task = tokio::spawn(async move {
            for _ in 0..2 {
                let Ok(len) = server.read_u16().await else {
                    break;
                };
                let mut req_buf = vec![0; len as usize];
                if server.read_exact(&mut req_buf).await.is_err() {
                    break;
                }
                let mut msg = Message::from_vec(&req_buf).unwrap();
                msg.set_message_type(MessageType::Response);
                let out = msg.to_vec().unwrap();
                server.write_u16(out.len() as u16).await.unwrap();
                server.write_all(&out).await.unwrap();
            }
        });
        dot_server_tasks.push(task);
        async move {
            dials.fetch_add(1, Ordering::SeqCst);
            Ok(Box::new(client) as clyntis_protocol::BoxStream)
        }
    })
    .await
    .unwrap();
    let elapsed = start.elapsed();
    assert_eq!(reply.id(), 501);
    assert_eq!(dot_dials.load(Ordering::SeqCst), 1);
    assert!(
        elapsed >= POOLED_QUERY_TIMEOUT && elapsed < POOLED_QUERY_TIMEOUT * 2,
        "expected single pooled timeout retry, took {elapsed:?}"
    );

    // Follow-up DoT query immediately reuses the fresh connection from the pool back (LIFO).
    let start2 = tokio::time::Instant::now();
    let q2 = request("fresh-dot.test.", 502);
    let reply2 =
        Resolver::query_dot_with(&dot_pool, dot_key, &q2, POOLED_QUERY_TIMEOUT, || async {
            dot_dials.fetch_add(1, Ordering::SeqCst);
            anyhow::bail!("should have reused fresh pooled DoT connection")
        })
        .await
        .unwrap();
    assert_eq!(reply2.id(), 502);
    assert_eq!(dot_dials.load(Ordering::SeqCst), 1);
    assert!(start2.elapsed() < Duration::from_millis(100));
    drop(dot_pool);
    for t in dot_server_tasks {
        t.await.unwrap();
    }

    // --- DoH: 4 hung pooled connections must time out once (POOLED_QUERY_TIMEOUT) and dial fresh ---
    let doh_pool: ConnPool<DohConn> = ConnPool::default();
    let doh_key = "https://hung.test/dns-query";
    let uri: http::Uri = doh_key.parse().unwrap();
    let mut _hung_doh_servers = Vec::new();
    for _ in 0..MAX_POOLED_CONNS_PER_KEY {
        let (client, server) = tokio::io::duplex(8192);
        let srv = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(async move {
            let service = hyper::service::service_fn(
                |_req: hyper::Request<hyper::body::Incoming>| async move {
                    std::future::pending::<
                        std::result::Result<
                            hyper::Response<http_body_util::Full<bytes::Bytes>>,
                            hyper::Error,
                        >,
                    >()
                    .await
                },
            );
            let _ = hyper::server::conn::http1::Builder::new()
                .serve_connection(hyper_util::rt::TokioIo::new(server), service)
                .await;
        }));
        _hung_doh_servers.push(srv);
        let (sender, conn) = hyper::client::conn::http1::Builder::new()
            .handshake(hyper_util::rt::TokioIo::new(client))
            .await
            .unwrap();
        doh_pool.push(
            doh_key,
            DohConn {
                sender,
                _driver: tokio_util::task::AbortOnDropHandle::new(tokio::spawn(conn)),
            },
        );
    }

    let doh_dials = Arc::new(AtomicUsize::new(0));
    let doh_servers = Arc::new(Mutex::new(Vec::new()));
    let make_fresh_doh = {
        let dials = Arc::clone(&doh_dials);
        let servers = Arc::clone(&doh_servers);
        move || {
            let dials = Arc::clone(&dials);
            let servers = Arc::clone(&servers);
            async move {
                dials.fetch_add(1, Ordering::SeqCst);
                let (client, server) = tokio::io::duplex(8192);
                let srv = tokio::spawn(async move {
                    let service = hyper::service::service_fn(
                        |req: hyper::Request<hyper::body::Incoming>| async move {
                            use http_body_util::BodyExt;
                            let body = req.into_body().collect().await.unwrap().to_bytes();
                            let mut msg = Message::from_vec(&body).unwrap();
                            msg.set_message_type(MessageType::Response);
                            let resp = hyper::Response::builder()
                                .status(200)
                                .header(http::header::CONTENT_TYPE, "application/dns-message")
                                .body(http_body_util::Full::new(bytes::Bytes::from(
                                    msg.to_vec().unwrap(),
                                )))
                                .unwrap();
                            Ok::<_, hyper::Error>(resp)
                        },
                    );
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(hyper_util::rt::TokioIo::new(server), service)
                        .await;
                });
                servers.lock().unwrap().push(srv);
                let (sender, conn) = hyper::client::conn::http1::Builder::new()
                    .handshake(hyper_util::rt::TokioIo::new(client))
                    .await
                    .unwrap();
                Ok(DohConn {
                    sender,
                    _driver: tokio_util::task::AbortOnDropHandle::new(tokio::spawn(conn)),
                })
            }
        }
    };

    let start = tokio::time::Instant::now();
    let q3 = request("hung-doh.test.", 601);
    let wire3 = q3.to_vec().unwrap();
    let reply3 = Resolver::query_doh_with(
        &doh_pool,
        doh_key,
        &uri,
        &wire3,
        &q3,
        POOLED_QUERY_TIMEOUT,
        make_fresh_doh.clone(),
    )
    .await
    .unwrap();
    let elapsed = start.elapsed();
    assert_eq!(reply3.id(), 601);
    assert_eq!(doh_dials.load(Ordering::SeqCst), 1);
    assert!(
        elapsed >= POOLED_QUERY_TIMEOUT && elapsed < POOLED_QUERY_TIMEOUT * 2,
        "expected single pooled DoH timeout retry, took {elapsed:?}"
    );

    // Follow-up DoH query immediately reuses the fresh connection (LIFO).
    let start2 = tokio::time::Instant::now();
    let q4 = request("fresh-doh.test.", 602);
    let wire4 = q4.to_vec().unwrap();
    let reply4 = Resolver::query_doh_with(
        &doh_pool,
        doh_key,
        &uri,
        &wire4,
        &q4,
        POOLED_QUERY_TIMEOUT,
        || async {
            doh_dials.fetch_add(1, Ordering::SeqCst);
            anyhow::bail!("should have reused fresh pooled DoH connection")
        },
    )
    .await
    .unwrap();
    assert_eq!(reply4.id(), 602);
    assert_eq!(doh_dials.load(Ordering::SeqCst), 1);
    assert!(start2.elapsed() < Duration::from_millis(100));

    drop(doh_pool);
    let servers: Vec<_> = doh_servers.lock().unwrap().drain(..).collect();
    for srv in servers {
        srv.await.unwrap();
    }
}
